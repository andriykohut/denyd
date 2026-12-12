package daemon_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/daemon"
)

func sshLine(ip string) []byte {
	return fmt.Appendf(nil, `{"_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Failed password for root from %s port 22 ssh2"}`, ip)
}

func get(d *daemon.Daemon, path string) string {
	rec := httptest.NewRecorder()
	d.Handler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec.Body.String()
}

func hasScript(scripts []string, text string) bool {
	return slices.ContainsFunc(scripts, func(script string) bool { return strings.Contains(script, text) })
}

// bannedBySSH makes two failed logins from ip, enough to trip the ssh rule.
func bannedBySSH(d *daemon.Daemon, ip string) {
	d.Observe("journald", sshLine(ip), now)
	d.Observe("journald", sshLine(ip), now.Add(time.Second))
}

func TestLogLinesBanAndAreVisible(t *testing.T) {
	stateDir := t.TempDir()
	d, scripts := refreshedIn(t, stateDir, false, nil)

	bannedBySSH(d, "198.51.100.9")

	if !hasScript(*scripts, "198.51.100.9 timeout 3600s") {
		t.Errorf("nft scripts %q do not ban 198.51.100.9 for an hour", *scripts)
	}

	var bans []daemon.BanView
	if err := json.Unmarshal([]byte(get(d, "/bans")), &bans); err != nil {
		t.Fatal(err)
	}
	if len(bans) != 1 {
		t.Fatalf("/bans listed %+v, want one ban", bans)
	}
	if b := bans[0]; b.IP != "198.51.100.9" || b.Country != "US" || b.Rule != "ssh" || b.Step != 1 || b.Expires.Sub(b.Since) != time.Hour {
		t.Errorf("/bans listed %+v, want 198.51.100.9 (US) banned by ssh at step 1 for 1h", b)
	}

	metrics := get(d, "/metrics")
	for _, want := range []string{
		`denyd_bans_total{rule="ssh",country="US"} 1`,
		`denyd_rule_hits_total{rule="ssh"} 2`,
		`denyd_lines_read_total{source="journald"} 2`,
		"denyd_active_bans 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %q:\n%s", want, metrics)
		}
	}

	st, err := ban.LoadState(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Bans) != 1 || st.Bans[0].Key != netip.MustParsePrefix("198.51.100.9/32") {
		t.Errorf("state.json holds %+v, want the ban on 198.51.100.9", st.Bans)
	}

	if got := d.Decide(netip.MustParseAddr("198.51.100.9"), now); got.Allow || got.Reason != "banned" {
		t.Errorf("Decide = %+v, want a deny with reason banned", got)
	}
}

func TestSilentRuleShowsInMetrics(t *testing.T) {
	d, _ := refreshed(t, false)

	metrics := get(d, "/metrics")
	for _, want := range []string{
		`denyd_rule_hits_total{rule="ssh"} 0`,
		`denyd_lines_read_total{source="journald"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics before any log line lacks %q:\n%s", want, metrics)
		}
	}
}

func TestMissingLogWarns(t *testing.T) {
	dir := t.TempDir()
	writeCountryFile(t, countryFile(dir, now), dbipRows)
	present, missing := filepath.Join(dir, "present.log"), filepath.Join(dir, "missing.log")
	if err := os.WriteFile(present, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const rule = `
[[rule]]
name = %q
source = %q
regex = '^(?P<ip>\S+)'
hits = 1
within = "1m"
ban = "1h"
`
	cfg, err := config.Parse([]byte("dry_run = true\n[http]\nlisten = \"127.0.0.1:0\"\n" +
		fmt.Sprintf(rule, "present", present) + fmt.Sprintf(rule, "missing", missing)))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	d, err := daemon.New(daemon.Options{
		Config:         cfg,
		StateDir:       dir,
		Nft:            func(string) error { return nil },
		Logger:         slog.New(slog.NewTextHandler(&logs, nil)),
		InterfaceAddrs: serverAddrs,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(t.Context())
	socket := filepath.Join(dir, "c.sock")
	stopped := make(chan error, 1)
	go func() { stopped <- d.Run(ctx, socket) }()
	for range 500 {
		if _, err = daemon.Call(socket, daemon.Request{Cmd: "bans"}); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if runErr := <-stopped; runErr != nil || err != nil {
		t.Fatalf("Run = %v, control socket: %v", runErr, err)
	}

	if want := "level=WARN msg=\"log file does not exist, waiting for it\" source=" + missing; !strings.Contains(logs.String(), want) {
		t.Errorf("logs lack %q:\n%s", want, logs.String())
	}
	if strings.Contains(logs.String(), present) {
		t.Errorf("logs complain about a file that exists:\n%s", logs.String())
	}
}

func TestBanSurvivesRestart(t *testing.T) {
	stateDir := t.TempDir()
	d, _ := refreshedIn(t, stateDir, false, nil)
	bannedBySSH(d, "198.51.100.9")

	restarted := newDaemonIn(t, stateDir, false, func(string) error { return nil }, nil)

	bans := restarted.Bans(now)
	if len(bans) != 1 || bans[0].IP != "198.51.100.9" {
		t.Errorf("Bans after a restart = %+v, want the ban on 198.51.100.9", bans)
	}
}

func TestHitCountSurvivesRestart(t *testing.T) {
	stateDir := t.TempDir()
	d, _ := refreshedIn(t, stateDir, false, nil)
	d.Observe("journald", sshLine("198.51.100.9"), now)

	// Run looks for the nft command, which the machine may not have.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := d.Run(ctx, filepath.Join(stateDir, "c.sock")); err != nil {
		t.Fatal(err)
	}

	restarted, _ := refreshedIn(t, stateDir, false, nil)
	later := now.Add(time.Second)
	restarted.Observe("journald", sshLine("198.51.100.9"), later)
	if bans := restarted.Bans(later); len(bans) != 1 || bans[0].IP != "198.51.100.9" {
		t.Errorf("Bans = %+v, want 198.51.100.9 banned by one hit before the restart and one after", bans)
	}
}

func TestGuardedAddressesNeverBanned(t *testing.T) {
	d, scripts := refreshed(t, false)

	tests := []struct {
		ip     string
		reason string
	}{
		{"127.0.0.1", "reserved"},
		{"192.0.2.200", "never-block"},
		{"198.51.100.10", "allowlisted"},
		{"203.0.113.20", "own"},
	}
	for _, tt := range tests {
		bannedBySSH(d, tt.ip)

		_, err := d.BanIP(netip.MustParseAddr(tt.ip), time.Hour, now)
		if err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("BanIP(%s) = %v, want an error naming %q", tt.ip, err, tt.reason)
		}
	}
	// A blocked country already keeps this address out, so its lines do not count.
	bannedBySSH(d, "203.0.113.9")

	if bans := d.Bans(now); len(bans) != 0 {
		t.Errorf("Bans = %+v, want none", bans)
	}
	if hasScript(*scripts, "bans4") {
		t.Errorf("nft scripts %q touch the bans set", *scripts)
	}
}

func TestManualBanAndUnban(t *testing.T) {
	var logs bytes.Buffer
	d, scripts := refreshedIn(t, t.TempDir(), false, slog.New(slog.NewTextHandler(&logs, nil)))
	ip := netip.MustParseAddr("198.51.100.11")

	permanent, err := d.BanIP(ip, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if !permanent.Expires.IsZero() {
		t.Errorf("BanIP with no duration expires at %s, want never", permanent.Expires)
	}
	if strings.Contains(get(d, "/bans"), `"expires"`) {
		t.Error("/bans shows an expiry for a permanent ban")
	}
	if _, err := d.BanIP(ip, -time.Hour, now); err == nil {
		t.Error("BanIP accepted a negative duration")
	}

	*scripts = nil
	if _, err := d.BanIP(ip, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"delete element inet denyd bans4 { 198.51.100.11 }\n",
		"add element inet denyd bans4 { 198.51.100.11 timeout 3600s }\n",
	}
	if !slices.Equal(*scripts, want) {
		t.Errorf("replacing a ban ran %q, want %q", *scripts, want)
	}

	*scripts = nil
	removed, err := d.UnbanIP(ip, now)
	if err != nil {
		t.Fatal(err)
	}
	if removed.IP != "198.51.100.11" || removed.Rule != "manual" {
		t.Errorf("UnbanIP returned %+v, want the manual ban on 198.51.100.11", removed)
	}
	if !slices.Equal(*scripts, want[:1]) {
		t.Errorf("UnbanIP ran %q, want %q", *scripts, want[:1])
	}
	if bans := d.Bans(now); len(bans) != 0 {
		t.Errorf("Bans after UnbanIP = %+v, want none", bans)
	}
	if _, err := d.UnbanIP(ip, now); err == nil {
		t.Error("UnbanIP of an address that is not banned succeeded")
	}

	for _, want := range []string{
		"msg=ban ip=198.51.100.11 country=US rule=manual duration=permanent",
		"msg=ban ip=198.51.100.11 country=US rule=manual duration=1h",
		"msg=unban ip=198.51.100.11 rule=manual",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %q:\n%s", want, logs.String())
		}
	}
}

func TestFailedBanPushIsRetried(t *testing.T) {
	var scripts []string
	var logs bytes.Buffer
	bansDown := true
	d := newDaemon(t, false, func(script string) error {
		scripts = append(scripts, script)
		if bansDown && strings.Contains(script, "bans4") {
			return errors.New("nft is down")
		}
		return nil
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err := d.Refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}

	bannedBySSH(d, "198.51.100.9")
	if !strings.Contains(logs.String(), "Problem: nft bans set") {
		t.Fatalf("the failed push opened no problem:\n%s", logs.String())
	}
	if _, err := d.UnbanIP(netip.MustParseAddr("198.51.100.9"), now); err == nil {
		t.Error("UnbanIP succeeded while nft is down")
	}
	if bans := d.Bans(now); len(bans) != 1 {
		t.Errorf("Bans after a failed UnbanIP = %+v, want the ban kept", bans)
	}

	bansDown = false
	scripts = nil
	if err := d.Refresh(t.Context(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !hasScript(scripts, "198.51.100.9 timeout") {
		t.Errorf("Refresh ran %q, which does not push the ban again", scripts)
	}
	if !strings.Contains(logs.String(), "Resolved: nft bans set") {
		t.Errorf("the problem was not resolved:\n%s", logs.String())
	}
}

func TestDryRunLogsWouldBan(t *testing.T) {
	stateDir := t.TempDir()
	var logs bytes.Buffer
	d, scripts := refreshedIn(t, stateDir, true, slog.New(slog.NewTextHandler(&logs, nil)))

	bannedBySSH(d, "198.51.100.9")

	if !strings.Contains(logs.String(), "msg=would-ban ip=198.51.100.9 country=US rule=ssh step=1 duration=1h") {
		t.Errorf("logs lack the would-ban line:\n%s", logs.String())
	}
	if len(*scripts) != 0 {
		t.Errorf("dry-run ran nft scripts: %q", *scripts)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dry-run wrote state.json (stat error: %v)", err)
	}
	if bans := d.Bans(now); len(bans) != 1 {
		t.Errorf("Bans = %+v, want the would-be ban", bans)
	}

	if _, err := d.UnbanIP(netip.MustParseAddr("198.51.100.9"), now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "msg=would-unban ip=198.51.100.9 rule=ssh") {
		t.Errorf("logs lack the would-unban line:\n%s", logs.String())
	}
}
