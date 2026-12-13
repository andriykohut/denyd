package ban_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
)

const (
	hour = time.Hour
	day  = 24 * hour
	week = 7 * day

	forgetAfter = 30 * day
)

var (
	t0    = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rules = map[string]ban.Limits{
		"ssh": {Hits: 3, Within: 10 * time.Minute, Ladder: []time.Duration{hour, day, week}},
		"web": {Hits: 1, Within: time.Minute, Ladder: []time.Duration{hour}},
	}
	ip = netip.MustParseAddr("203.0.113.9")
)

func newEngine() *ban.Engine {
	return ban.NewEngine(rules, forgetAfter, ban.State{}, t0)
}

// hitTimes sends one hit per entry of times and returns the result of the last.
func hitTimes(e *ban.Engine, rule string, ip netip.Addr, times ...time.Time) (ban.Ban, bool) {
	var b ban.Ban
	var banned bool
	for _, at := range times {
		b, banned = e.Hit(rule, ip, at)
	}
	return b, banned
}

// sshBan sends the three hits that ban ip under the ssh rule, all at the same time.
func sshBan(t *testing.T, e *ban.Engine, ip netip.Addr, at time.Time) ban.Ban {
	t.Helper()
	b, banned := hitTimes(e, "ssh", ip, at, at, at)
	if !banned {
		t.Fatalf("three ssh hits at %v did not ban %v", at, ip)
	}
	return b
}

func TestThresholdWithinWindow(t *testing.T) {
	e := newEngine()
	for _, at := range []time.Time{t0, t0.Add(time.Minute)} {
		if _, banned := e.Hit("ssh", ip, at); banned {
			t.Fatalf("banned by hit at %v, before the threshold", at)
		}
	}

	third := t0.Add(2 * time.Minute)
	b, banned := e.Hit("ssh", ip, third)
	if !banned {
		t.Fatal("third hit within the window did not ban")
	}
	want := ban.Ban{Key: netip.MustParsePrefix("203.0.113.9/32"), Rule: "ssh", Since: third, Expires: third.Add(hour), Step: 1}
	if b != want {
		t.Errorf("ban = %+v, want %+v", b, want)
	}
}

func TestHitsSpreadBeyondWindowDoNotBan(t *testing.T) {
	e := newEngine()
	if _, banned := hitTimes(e, "ssh", ip, t0, t0.Add(6*time.Minute), t0.Add(12*time.Minute)); banned {
		t.Error("three hits spread over 12 minutes banned with a 10 minute window")
	}
}

func TestLadderClimbsAndRepeatsLastStep(t *testing.T) {
	e := newEngine()
	var got []time.Duration
	at := t0
	for range 4 {
		b := sshBan(t, e, ip, at)
		got = append(got, b.Expires.Sub(b.Since))
		at = b.Expires
	}
	want := []time.Duration{hour, day, week, week}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("durations = %v, want %v", got, want)
			break
		}
	}
}

func TestRepeatCountsAcrossRules(t *testing.T) {
	e := newEngine()
	web, banned := e.Hit("web", ip, t0)
	if !banned {
		t.Fatal("web hit did not ban")
	}

	b := sshBan(t, e, ip, web.Expires)
	if b.Step != 2 || b.Expires.Sub(b.Since) != day {
		t.Errorf("ssh ban after a web ban = step %d for %v, want step 2 for %v", b.Step, b.Expires.Sub(b.Since), day)
	}
}

func TestHistoryForgotten(t *testing.T) {
	e := newEngine()
	first := sshBan(t, e, ip, t0)

	b := sshBan(t, e, ip, first.Expires.Add(forgetAfter+time.Second))
	if b.Step != 1 {
		t.Errorf("step = %d after the history was forgotten, want 1", b.Step)
	}
}

func TestHitsWhileBannedAreIgnored(t *testing.T) {
	e := newEngine()
	first := sshBan(t, e, ip, t0)

	for range 10 {
		if _, banned := e.Hit("ssh", ip, t0.Add(time.Minute)); banned {
			t.Fatal("hit on a banned address produced a ban")
		}
	}

	b := sshBan(t, e, ip, first.Expires)
	if b.Step != 2 {
		t.Errorf("step = %d after hits during the ban, want 2", b.Step)
	}
}

func TestIPv6GroupedByPrefix64(t *testing.T) {
	e := newEngine()
	var b ban.Ban
	var banned bool
	for _, addr := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
		b, banned = e.Hit("ssh", netip.MustParseAddr(addr), t0)
	}
	if !banned {
		t.Fatal("hits from three addresses of one /64 did not ban")
	}
	if want := netip.MustParsePrefix("2001:db8::/64"); b.Key != want {
		t.Errorf("key = %v, want %v", b.Key, want)
	}
	if _, ok := e.Banned(netip.MustParseAddr("2001:db8::ffff"), t0); !ok {
		t.Error("another address of the banned /64 is not banned")
	}
}

func TestManualBanReplacesAndUnbanClearsHistory(t *testing.T) {
	e := newEngine()
	sshBan(t, e, ip, t0)

	manual := e.Ban(ip, 0, t0)
	if manual.Rule != "manual" || manual.Step != 0 || !manual.Expires.IsZero() {
		t.Errorf("manual ban = %+v, want rule manual, step 0, no expiry", manual)
	}
	if _, ok := e.Banned(ip, t0.Add(100*week)); !ok {
		t.Error("permanent ban expired")
	}

	if _, ok := e.Unban(ip); !ok {
		t.Fatal("Unban found no ban")
	}
	if _, ok := e.Banned(ip, t0); ok {
		t.Error("still banned after Unban")
	}
	if b := sshBan(t, e, ip, t0); b.Step != 1 {
		t.Errorf("step = %d after Unban, want 1", b.Step)
	}
}

func TestStateRoundTrip(t *testing.T) {
	e := newEngine()
	other := netip.MustParseAddr("198.51.100.7")
	first := sshBan(t, e, ip, t0)
	sshBan(t, e, other, t0.Add(time.Minute))

	path := filepath.Join(t.TempDir(), "state.json")
	if err := ban.SaveState(path, e.State(t0)); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file: info %v, err %v, want mode 0600", info, err)
	}
	st, err := ban.LoadState(path)
	if err != nil {
		t.Fatal(err)
	}

	restored := ban.NewEngine(rules, forgetAfter, st, t0)
	want, got := e.Active(t0), restored.Active(t0)
	if len(want) != 2 || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("restored bans = %+v, want %+v", got, want)
	}
	if b := sshBan(t, restored, ip, first.Expires); b.Step != 2 {
		t.Errorf("step = %d after restoring state, want 2", b.Step)
	}
}

func TestRestoredHitsFollowChangedRules(t *testing.T) {
	before := map[string]ban.Limits{
		"ssh": {Hits: 5, Within: 10 * time.Minute, Ladder: []time.Duration{hour}},
		"old": {Hits: 5, Within: 10 * time.Minute, Ladder: []time.Duration{hour}},
	}
	e := ban.NewEngine(before, forgetAfter, ban.State{}, t0)
	last := t0.Add(10 * time.Minute)
	hitTimes(e, "ssh", ip, t0, t0.Add(time.Minute), t0.Add(9*time.Minute), last)
	hitTimes(e, "old", ip, last)

	// rules lowers ssh to 3 hits and has no rule "old".
	now := last.Add(90 * time.Second)
	restored := ban.NewEngine(rules, forgetAfter, e.State(last), now)

	if hits := restored.State(now).Hits; len(hits) != 1 || hits[0].Rule != "ssh" {
		t.Errorf("restored hits = %+v, want those of ssh only", hits)
	}
	if _, banned := restored.Hit("ssh", ip, now); !banned {
		t.Error("not banned by the third hit within 10m after hits was lowered to 3")
	}
}

func TestHitsUnsaved(t *testing.T) {
	e := newEngine()
	if e.HitsUnsaved() {
		t.Error("a new engine has unsaved hits")
	}
	e.Hit("ssh", ip, t0)
	if !e.HitsUnsaved() {
		t.Error("a counted hit is not reported as unsaved")
	}
	sshBan(t, e, netip.MustParseAddr("198.51.100.7"), t0)
	e.State(t0)
	e.Hit("ssh", netip.MustParseAddr("198.51.100.7"), t0)
	if e.HitsUnsaved() {
		t.Error("a hit from a banned address, which does not count, is reported as unsaved")
	}
}

func TestLoadStateMissingFile(t *testing.T) {
	st, err := ban.LoadState(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 1 || len(st.Bans) != 0 || len(st.History) != 0 {
		t.Errorf("state = %+v, want empty version 1", st)
	}
}
