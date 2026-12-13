// Package ban decides when an address is banned and for how long. It counts
// hits in a sliding window, escalates the ban length for repeat offenders, and
// keeps the state that survives a restart. It does not touch the firewall.
package ban

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Limits is when a rule bans and for how long. Hits within Within trigger the
// next step of Ladder, and the last step repeats once the ladder runs out.
type Limits struct {
	Hits   int
	Within time.Duration
	Ladder []time.Duration
}

// KeyOf returns the range that is banned together with ip: the address itself
// for IPv4, its /64 for IPv6.
func KeyOf(ip netip.Addr) netip.Prefix {
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	key, _ := ip.Prefix(bits)
	return key
}

// KeyText returns key as denyd prints it, and as ban and unban accept it back:
// the address for an IPv4 key, the /64 prefix for an IPv6 one.
func KeyText(key netip.Prefix) string {
	if key.IsSingleIP() {
		return key.Addr().String()
	}
	return key.String()
}

type windowKey struct {
	rule string
	key  netip.Prefix
}

// Engine is safe for concurrent use.
type Engine struct {
	rules       map[string]Limits
	forgetAfter time.Duration

	mu      sync.RWMutex
	windows map[windowKey][]time.Time // the latest hits, oldest first, at most Limits.Hits
	bans    map[netip.Prefix]Ban
	history map[netip.Prefix]Record

	hitsUnsaved atomic.Bool // cleared under a read lock, so State does not hold up Banned
}

// NewEngine restores st, dropping what has expired by now: bans, forgotten
// history, and hits that are too old to count or belong to no rule in rules.
func NewEngine(rules map[string]Limits, forgetAfter time.Duration, st State, now time.Time) *Engine {
	e := &Engine{
		rules:       rules,
		forgetAfter: forgetAfter,
		windows:     map[windowKey][]time.Time{},
		bans:        map[netip.Prefix]Ban{},
		history:     map[netip.Prefix]Record{},
	}
	for _, b := range st.Bans {
		e.bans[b.Key] = b
	}
	for _, r := range st.History {
		e.history[r.Key] = r
	}
	for _, w := range st.Hits {
		e.windows[windowKey{w.Rule, w.Key}] = w.Times
	}
	e.Sweep(now)
	return e
}

// Hit records one matched log line from ip and returns the new ban when it
// pushes the address over the rule's threshold. Hits on a banned address are
// ignored, so they neither count toward the next ban nor extend this one.
func (e *Engine) Hit(rule string, ip netip.Addr, now time.Time) (Ban, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	key := KeyOf(ip)
	if e.activeBan(key, now) {
		return Ban{}, false
	}
	e.hitsUnsaved.Store(true)
	limits := e.rules[rule]
	wk := windowKey{rule, key}
	window := append(e.windows[wk], now)
	// A restored window can be several hits over a limit that was lowered.
	if extra := len(window) - limits.Hits; extra > 0 {
		window = window[extra:]
	}
	if len(window) < limits.Hits || now.Sub(window[0]) > limits.Within {
		e.windows[wk] = window
		return Ban{}, false
	}
	delete(e.windows, wk)

	rec := e.history[key]
	if e.forgotten(rec, now) {
		rec = Record{Key: key}
	}
	step := min(rec.Count+1, len(limits.Ladder))
	b := Ban{Key: key, Rule: rule, Since: now, Expires: now.Add(limits.Ladder[step-1]), Step: step}
	e.bans[key] = b
	e.history[key] = Record{Key: key, Count: rec.Count + 1, LastEnd: b.Expires}
	return b, true
}

// Banned returns the ban in force on ip's range at now, and whether there is one.
func (e *Engine) Banned(ip netip.Addr, now time.Time) (Ban, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, ok := e.bans[KeyOf(ip)]
	if !ok || !b.activeAt(now) {
		return Ban{}, false
	}
	return b, true
}

// Ban bans ip's range by hand for d, or forever when d is 0, replacing any
// active ban. The history that sets the next automatic ban's step is untouched.
func (e *Engine) Ban(ip netip.Addr, d time.Duration, now time.Time) Ban {
	e.mu.Lock()
	defer e.mu.Unlock()

	b := Ban{Key: KeyOf(ip), Rule: "manual", Since: now}
	if d != 0 {
		b.Expires = now.Add(d)
	}
	e.bans[b.Key] = b
	return b
}

// Unban lifts the ban on ip's range and forgets its history, so the next
// automatic ban starts at step 1. It reports whether there was a ban to lift;
// without one, it changes nothing.
func (e *Engine) Unban(ip netip.Addr) (Ban, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	key := KeyOf(ip)
	b, ok := e.bans[key]
	if ok {
		delete(e.bans, key)
		delete(e.history, key)
	}
	return b, ok
}

// Active returns the bans in force at now, oldest first.
func (e *Engine) Active(now time.Time) []Ban {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.active(now)
}

// Sweep removes and returns the bans that have expired by now. It also drops
// hit windows too old to ever reach a threshold and history that has been
// forgotten.
func (e *Engine) Sweep(now time.Time) []Ban {
	e.mu.Lock()
	defer e.mu.Unlock()

	var expired []Ban
	for key, b := range e.bans {
		if !b.activeAt(now) {
			expired = append(expired, b)
			delete(e.bans, key)
		}
	}
	for wk, window := range e.windows {
		if now.Sub(window[len(window)-1]) > e.rules[wk.rule].Within {
			delete(e.windows, wk)
		}
	}
	for key, rec := range e.history {
		if e.forgotten(rec, now) {
			delete(e.history, key)
		}
	}
	return expired
}

// HitsUnsaved reports whether a hit has counted since the last call to State.
func (e *Engine) HitsUnsaved() bool { return e.hitsUnsaved.Load() }

// State returns what to persist at now: the active bans, the history that has
// not been forgotten and the hits that have not led to a ban. The caller is
// expected to save it, so HitsUnsaved is false until the next hit counts.
func (e *Engine) State(now time.Time) State {
	e.mu.RLock()
	defer e.mu.RUnlock()

	e.hitsUnsaved.Store(false)
	st := State{Version: 1, Bans: e.active(now)}
	for _, rec := range e.history {
		if !e.forgotten(rec, now) {
			st.History = append(st.History, rec)
		}
	}
	slices.SortFunc(st.History, func(a, b Record) int { return a.Key.Compare(b.Key) })
	for wk, window := range e.windows {
		st.Hits = append(st.Hits, Window{Key: wk.key, Rule: wk.rule, Times: slices.Clone(window)})
	}
	slices.SortFunc(st.Hits, func(a, b Window) int {
		return cmp.Or(a.Key.Compare(b.Key), cmp.Compare(a.Rule, b.Rule))
	})
	return st
}

func (b Ban) activeAt(now time.Time) bool {
	return b.Expires.IsZero() || now.Before(b.Expires)
}

// activeBan expects e.mu to be held.
func (e *Engine) activeBan(key netip.Prefix, now time.Time) bool {
	b, ok := e.bans[key]
	return ok && b.activeAt(now)
}

// active expects e.mu to be held.
func (e *Engine) active(now time.Time) []Ban {
	var bans []Ban
	for b := range maps.Values(e.bans) {
		if b.activeAt(now) {
			bans = append(bans, b)
		}
	}
	slices.SortFunc(bans, func(a, b Ban) int {
		return cmp.Or(a.Since.Compare(b.Since), a.Key.Compare(b.Key))
	})
	return bans
}

// forgotten expects e.mu to be held.
func (e *Engine) forgotten(rec Record, now time.Time) bool {
	return now.Sub(rec.LastEnd) > e.forgetAfter && !e.activeBan(rec.Key, now)
}
