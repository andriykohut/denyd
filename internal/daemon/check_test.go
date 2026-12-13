package daemon_test

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/daemon"
	"github.com/andriykohut/denyd/internal/netlist"
	"github.com/andriykohut/denyd/internal/nft"
)

const dbipRows = "203.0.113.0,203.0.113.255,XX\n198.51.100.0,198.51.100.255,US\n"

var now = time.Now()

var (
	blockScript = nft.ReplaceSet("block", []netlist.Range{addrRange("192.0.2.0", "192.0.2.127"), addrRange("203.0.113.0", "203.0.113.255")})
	allowScript = nft.ReplaceSet("allow", []netlist.Range{addrRange("192.0.2.128", "192.0.2.255"), addrRange("198.51.100.10", "198.51.100.10"), addrRange("203.0.113.20", "203.0.113.20")})
)

// serverAddrs stands in for the server's interfaces: loopback, a private
// address and a public one in the blocked country.
func serverAddrs() ([]net.Addr, error) {
	return []net.Addr{ifaceAddr("127.0.0.1/8"), ifaceAddr("10.0.0.5/8"), ifaceAddr("203.0.113.20/24")}, nil
}

func ifaceAddr(cidr string) net.Addr {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return &net.IPNet{IP: ip, Mask: network.Mask}
}

// refreshed returns a daemon that has done its first Refresh, and the nft
// scripts it has run.
func refreshed(t *testing.T, dryRun bool) (*daemon.Daemon, *[]string) {
	t.Helper()
	return refreshedIn(t, t.TempDir(), dryRun, nil)
}

func refreshedIn(t *testing.T, stateDir string, dryRun bool, logger *slog.Logger) (*daemon.Daemon, *[]string) {
	t.Helper()
	var scripts []string
	d := newDaemonIn(t, stateDir, dryRun, func(script string) error { scripts = append(scripts, script); return nil }, logger)
	if err := d.Refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	return d, &scripts
}

func newDaemon(t *testing.T, dryRun bool, runNft func(script string) error, logger *slog.Logger) *daemon.Daemon {
	t.Helper()
	return newDaemonIn(t, t.TempDir(), dryRun, runNft, logger)
}

func newDaemonIn(t *testing.T, stateDir string, dryRun bool, runNft func(script string) error, logger *slog.Logger) *daemon.Daemon {
	t.Helper()
	writeCountryFile(t, countryFile(stateDir, now), dbipRows)
	bodies := map[string]string{
		"/block":  "192.0.2.0/25\n203.0.113.64/26\n",
		"/block2": "203.0.113.64/27\n",
		"/never":  "192.0.2.128/25\n",
	}
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, bodies[r.URL.Path])
	}))
	t.Cleanup(lists.Close)
	cfg, err := config.Parse(fmt.Appendf(nil, `
dry_run = %t
[http]
listen = "127.0.0.1:0"
[allow]
addresses = ["198.51.100.10"]
[countries]
block = ["XX"]
[[blocklist]]
url = "%[2]s/block"
every = "1h"
[[blocklist]]
url = "%[2]s/block2"
every = "1h"
[[never_block]]
url = "%[2]s/never"
every = "1h"
[[rule]]
name = "ssh"
source = "journald"
unit = "ssh.service"
regex = 'Failed password for .* from (?P<ip>\S+)'
hits = 2
within = "10m"
ban = ["1h", "1d"]
notify = true
`, dryRun, lists.URL))
	if err != nil {
		t.Fatal(err)
	}
	d, err := daemon.New(daemon.Options{Config: cfg, StateDir: stateDir, Nft: runNft, Logger: logger, InterfaceAddrs: serverAddrs})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func countryFile(stateDir string, month time.Time) string {
	return filepath.Join(stateDir, "dbip-country-lite-"+month.UTC().Format("2006-01")+".csv.gz")
}

func writeCountryFile(t *testing.T, path, rows string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	fmt.Fprint(zw, rows)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func addrRange(from, to string) netlist.Range {
	return netlist.Range{From: netip.MustParseAddr(from), To: netip.MustParseAddr(to)}
}

func TestDecide(t *testing.T) {
	d, scripts := refreshed(t, false)

	tests := []struct {
		ip     string
		allow  bool
		reason string
	}{
		{"203.0.113.9", false, "country:XX"},
		{"198.51.100.10", true, "allowlist"},
		{"198.51.100.11", true, "ok"},
		{"192.0.2.5", false, "blocklist"},
		{"192.0.2.200", true, "never-block"},
		{"10.1.2.3", true, "reserved"},
		{"203.0.113.20", true, "own"},
	}
	for _, tt := range tests {
		got := d.Decide(netip.MustParseAddr(tt.ip), now)
		if got.Allow != tt.allow || got.Reason != tt.reason {
			t.Errorf("Decide(%s) = %+v, want allow=%t reason=%q", tt.ip, got, tt.allow, tt.reason)
		}
	}

	for _, want := range []string{blockScript, allowScript} {
		if !slices.Contains(*scripts, want) {
			t.Errorf("nft scripts %q lack %q", *scripts, want)
		}
	}
}

func TestOwnAddressesAreFollowed(t *testing.T) {
	stateDir := t.TempDir()
	writeCountryFile(t, countryFile(stateDir, now), dbipRows)
	cfg, err := config.Parse([]byte("[countries]\nblock = [\"XX\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	var scripts []string
	var addrs []net.Addr
	var addrsErr error
	d, err := daemon.New(daemon.Options{
		Config:         cfg,
		StateDir:       stateDir,
		Nft:            func(script string) error { scripts = append(scripts, script); return nil },
		InterfaceAddrs: func() ([]net.Addr, error) { return addrs, addrsErr },
	})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.20")

	if err := d.Refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if got := d.Decide(ip, now); got.Reason != "country:XX" {
		t.Errorf("before the server has the address, Decide = %+v, want country:XX", got)
	}

	addrs = []net.Addr{ifaceAddr("203.0.113.20/24")}
	scripts = nil
	later := now.Add(time.Minute)
	if err := d.Refresh(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	if got := d.Decide(ip, later); got.Reason != "own" {
		t.Errorf("once the server has the address, Decide = %+v, want own", got)
	}
	if want := nft.ReplaceSet("allow", []netlist.Range{addrRange("203.0.113.20", "203.0.113.20")}); !slices.Contains(scripts, want) {
		t.Errorf("nft scripts %q lack %q", scripts, want)
	}

	addrs, addrsErr = nil, errors.New("netlink is down")
	later = later.Add(time.Minute)
	if err := d.Refresh(t.Context(), later); !errors.Is(err, addrsErr) {
		t.Errorf("Refresh = %v, want %v", err, addrsErr)
	}
	if got := d.Decide(ip, later); got.Reason != "own" {
		t.Errorf("after a failed look at the interfaces, Decide = %+v, want own", got)
	}
}

func TestShrunkCountryFileIsRefused(t *testing.T) {
	stateDir := t.TempDir()
	d := newDaemonIn(t, stateDir, false, func(string) error { return nil }, nil)
	writeCountryFile(t, countryFile(stateDir, now), dbipRows+"192.0.2.0,192.0.2.255,US\n")
	if err := d.Refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}

	later := now.AddDate(0, 1, 0)
	shrunk := countryFile(stateDir, later)
	writeCountryFile(t, shrunk, "198.51.100.0,198.51.100.255,US\n")
	if err := d.Refresh(t.Context(), later); err == nil || !strings.Contains(err.Error(), "db-ip") {
		t.Errorf("Refresh = %v, want a db-ip error", err)
	}
	if got := d.Decide(netip.MustParseAddr("203.0.113.9"), later); got.Reason != "country:XX" {
		t.Errorf("Decide = %+v, want the earlier file's country:XX", got)
	}
	if _, err := os.Stat(shrunk); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the shrunk file is still there (stat error: %v)", err)
	}
	if _, err := os.Stat(countryFile(stateDir, now)); err != nil {
		t.Errorf("the file in use was removed: %v", err)
	}
}

func TestCountryFileIsReadOnceAMonth(t *testing.T) {
	stateDir := t.TempDir()
	d := newDaemonIn(t, stateDir, false, func(string) error { return nil }, nil)
	reason := func(at time.Time) string {
		t.Helper()
		if err := d.Refresh(t.Context(), at); err != nil {
			t.Fatal(err)
		}
		return d.Decide(netip.MustParseAddr("203.0.113.9"), at).Reason
	}
	const usRows = "203.0.113.0,203.0.113.255,US\n198.51.100.0,198.51.100.255,US\n"

	jan := time.Date(2030, 1, 10, 12, 0, 0, 0, time.UTC)
	writeCountryFile(t, countryFile(stateDir, jan), dbipRows)
	if got := reason(jan); got != "country:XX" {
		t.Fatalf("Decide = %q, want country:XX", got)
	}
	writeCountryFile(t, countryFile(stateDir, jan), usRows)
	if got := reason(jan.AddDate(0, 0, 1)); got != "country:XX" {
		t.Errorf("a day later Decide = %q, want country:XX from the file already loaded", got)
	}
	feb := jan.AddDate(0, 1, 0)
	writeCountryFile(t, countryFile(stateDir, feb), usRows)
	if got := reason(feb); got != "ok" {
		t.Errorf("next month Decide = %q, want ok from the new file", got)
	}
}

// A restart reuses a stored list younger than every; after that the list is
// downloaded each time it is due, however recent the stored copy.
func TestBlocklistIsDownloadedWhenDue(t *testing.T) {
	stateDir := t.TempDir()
	writeCountryFile(t, countryFile(stateDir, now), dbipRows)
	body := "192.0.2.0/25\n"
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	t.Cleanup(lists.Close)
	cfg, err := config.Parse(fmt.Appendf(nil, "[[blocklist]]\nurl = %q\nevery = \"1h\"\n", lists.URL))
	if err != nil {
		t.Fatal(err)
	}
	start := func() *daemon.Daemon {
		t.Helper()
		d, err := daemon.New(daemon.Options{Config: cfg, StateDir: stateDir, Nft: func(string) error { return nil }, InterfaceAddrs: serverAddrs})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	ip := netip.MustParseAddr("192.0.2.200")
	reason := func(d *daemon.Daemon, at time.Time) string {
		t.Helper()
		if err := d.Refresh(t.Context(), at); err != nil {
			t.Fatal(err)
		}
		return d.Decide(ip, at).Reason
	}

	if got := reason(start(), now); got != "ok" {
		t.Fatalf("Decide = %q, want ok", got)
	}
	body = "192.0.2.128/25\n"
	restarted := start()
	if got := reason(restarted, now); got != "ok" {
		t.Errorf("after a restart Decide = %q, want ok from the stored list", got)
	}
	if got := reason(restarted, now.Add(time.Hour)); got != "blocklist" {
		t.Errorf("an hour later Decide = %q, want blocklist from a fresh download", got)
	}
}

func TestFailedNftPushIsRetried(t *testing.T) {
	var scripts []string
	var logs bytes.Buffer
	blockSetDown := true
	d := newDaemon(t, false, func(script string) error {
		scripts = append(scripts, script)
		if blockSetDown && strings.Contains(script, "block4") {
			return errors.New("nft is down")
		}
		return nil
	}, slog.New(slog.NewTextHandler(&logs, nil)))

	err := d.Refresh(t.Context(), now)
	if err == nil || !strings.Contains(err.Error(), "nft block set") {
		t.Fatalf("first Refresh = %v, want the block set push error", err)
	}
	if strings.Contains(logs.String(), "Resolved") {
		t.Errorf("the allow push resolved the block problem: %s", logs.String())
	}

	blockSetDown = false
	scripts = nil
	if err := d.Refresh(t.Context(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(scripts, blockScript) {
		t.Errorf("second Refresh ran %q, which lacks %q", scripts, blockScript)
	}
	if !strings.Contains(logs.String(), "Resolved: nft block set") {
		t.Errorf("the block problem was not resolved: %s", logs.String())
	}
}

func TestCheckEndpoint(t *testing.T) {
	d, _ := refreshed(t, false)

	tests := []struct {
		name       string
		remoteAddr string
		ips        []string
		status     int
		body       string
	}{
		{"blocked visitor via local proxy", "127.0.0.1:5555", []string{"203.0.113.9"}, 403, "Access denied"},
		{"allowed visitor via local proxy", "127.0.0.1:5555", []string{"198.51.100.11"}, 200, ""},
		{"header from a non-local peer is ignored", "192.0.2.50:5555", []string{"203.0.113.9"}, 200, ""},
		{"no header", "127.0.0.1:5555", nil, 200, ""},
		{"two headers are ignored", "127.0.0.1:5555", []string{"203.0.113.9", "198.51.100.11"}, 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/check", nil)
			req.RemoteAddr = tt.remoteAddr
			for _, ip := range tt.ips {
				req.Header.Add("X-Denyd-IP", ip)
			}
			rec := httptest.NewRecorder()
			d.Handler().ServeHTTP(rec, req)
			if rec.Code != tt.status || rec.Body.String() != tt.body {
				t.Errorf("got %d %q, want %d %q", rec.Code, rec.Body.String(), tt.status, tt.body)
			}
		})
	}
}

func TestDryRunNeverDenies(t *testing.T) {
	d, scripts := refreshed(t, true)

	got := d.Decide(netip.MustParseAddr("203.0.113.9"), now)
	if !got.Allow || got.Reason != "country:XX" {
		t.Errorf("Decide in dry-run = %+v, want an allow that keeps reason country:XX", got)
	}
	if len(*scripts) != 0 {
		t.Errorf("dry-run ran nft scripts: %q", *scripts)
	}
}
