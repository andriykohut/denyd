// Package match turns one log record into the address a rule blames for it.
package match

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

// Line is one log record. Fields is nil unless Raw is a JSON object.
type Line struct {
	Raw    []byte
	Fields map[string]any
}

func Parse(raw []byte) Line {
	line := Line{Raw: raw}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		var fields map[string]any
		if json.Unmarshal(raw, &fields) == nil {
			line.Fields = fields
		}
	}
	return line
}

type Matcher struct {
	rule      config.Rule
	regex     *regexp.Regexp // nil when the rule reads the address from a JSON field
	ipGroup   int
	timeGroup int // -1 when the regex has no group "time"
}

// New returns the matcher for r. It panics when r.Regex does not compile, which
// config.Parse rules out.
func New(r config.Rule) *Matcher {
	m := &Matcher{rule: r, timeGroup: -1}
	if r.Regex != "" {
		re := regexp.MustCompile(r.Regex)
		m.regex, m.ipGroup, m.timeGroup = re, re.SubexpIndex("ip"), re.SubexpIndex("time")
	}
	return m
}

// Timed reports whether the rule can tell when a line was logged: a journald
// rule always can, a file rule when it names the time.
func (m *Matcher) Timed() bool {
	return m.rule.Source == "journald" || m.rule.Time != "" || m.timeGroup >= 0
}

// Time returns when l, a line that Match accepts, was logged. It fails when the
// rule is not Timed, or the line's time is missing or does not fit the rule's
// time_format. now settles the year of a time written without one.
func (m *Matcher) Time(l Line, now time.Time) (time.Time, error) {
	var text string
	switch {
	case m.rule.Source == "journald":
		text, _ := l.Fields["__REALTIME_TIMESTAMP"].(string)
		us, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return time.Time{}, errors.New("journal entry has no __REALTIME_TIMESTAMP")
		}
		return time.UnixMicro(us), nil
	case m.rule.Time != "":
		switch v := lookup(l.Fields, m.rule.Time).(type) {
		case string:
			text = v
		case float64:
			text = strconv.FormatFloat(v, 'f', -1, 64)
		default:
			return time.Time{}, fmt.Errorf("no time in field %q", m.rule.Time)
		}
	case m.timeGroup >= 0:
		groups := m.regex.FindStringSubmatch(string(l.Raw))
		if groups == nil {
			return time.Time{}, errors.New("the line does not match the rule")
		}
		text = groups[m.timeGroup]
	default:
		return time.Time{}, fmt.Errorf("rule %q has no time", m.rule.Name)
	}
	return m.rule.TimeFormat.Parse(text, now)
}

// Match returns the address the rule finds in l, or false when the line does
// not match the rule or the text found is not an IP address. The address has
// no IPv6 zone, since the zone is free text from the log, and an IPv4-mapped
// IPv6 address is returned as the IPv4 address, so one host is counted once.
func (m *Matcher) Match(l Line) (netip.Addr, bool) {
	text, ok := m.addressText(l)
	if !ok {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func (m *Matcher) addressText(l Line) (string, bool) {
	switch {
	case m.rule.Source == "journald":
		return m.fromJournal(l)
	case m.regex != nil:
		return m.fromRegex(string(l.Raw))
	default:
		return m.fromField(l)
	}
}

func (m *Matcher) fromJournal(l Line) (string, bool) {
	if m.rule.Unit != "" && l.Fields["_SYSTEMD_UNIT"] != m.rule.Unit {
		return "", false
	}
	if !m.counts(l.Fields) {
		return "", false
	}
	message, ok := l.Fields["MESSAGE"].(string)
	if !ok {
		return "", false
	}
	return m.fromRegex(message)
}

func (m *Matcher) fromField(l Line) (string, bool) {
	if !m.counts(l.Fields) {
		return "", false
	}
	text, ok := lookup(l.Fields, m.rule.IP).(string)
	return text, ok
}

func (m *Matcher) fromRegex(text string) (string, bool) {
	groups := m.regex.FindStringSubmatch(text)
	if groups == nil {
		return "", false
	}
	return groups[m.ipGroup], true
}

func (m *Matcher) counts(fields map[string]any) bool {
	if !allHold(fields, m.rule.When) {
		return false
	}
	return !slices.ContainsFunc(m.rule.Unless, func(c config.Conditions) bool { return allHold(fields, c) })
}

func allHold(fields map[string]any, conditions config.Conditions) bool {
	for path, condition := range conditions {
		if !satisfies(lookup(fields, path), condition) {
			return false
		}
	}
	return true
}

// lookup follows a dotted path through nested JSON objects and returns nil
// when any step is missing.
func lookup(fields map[string]any, path string) any {
	var current any = fields
	for key := range strings.SplitSeq(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[key]
	}
	return current
}

func satisfies(value any, c config.Condition) bool {
	if c.Regex != nil {
		text, ok := value.(string)
		return ok && c.Regex.MatchString(text)
	}
	return slices.ContainsFunc(c.Values, func(want any) bool { return equal(value, want) })
}

// equal reports whether a decoded JSON value equals a decoded TOML value. A
// JSON number (float64) equals a TOML integer or float of the same value.
func equal(got, want any) bool {
	switch w := want.(type) {
	case int64:
		return got == float64(w)
	case float64, string, bool:
		return got == w
	}
	return false
}
