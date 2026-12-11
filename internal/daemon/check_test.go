package daemon_test

import (
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/daemon"
	"github.com/andriykohut/denyd/internal/netlist"
	"github.com/andriykohut/denyd/internal/nft"
)

const dbipRows = "203.0.113.0,203.0.113.255,XX\n198.51.100.0,198.51.100.255,US\n"

var now = time.Now()

// refreshed returns a daemon that has done its first Refresh, and the nft
// scripts it has run.
func refreshed(t *testing.T, dryRun bool) (*daemon.Daemon, *[]string) {
	t.Helper()
	stateDir := t.TempDir()
	writeCountryFile(t, stateDir)
	bodies := map[string]string{"/block": "192.0.2.0/25\n", "/never": "192.0.2.128/25\n"}
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, bodies[r.URL.Path])
	}))
	t.Cleanup(lists.Close)
	cfg, err := config.Parse(fmt.Appendf(nil, `
dry_run = %t
[allow]
addresses = ["198.51.100.10"]
[countries]
block = ["XX"]
[[blocklist]]
url = "%[2]s/block"
every = "1h"
[[never_block]]
url = "%[2]s/never"
every = "1h"
`, dryRun, lists.URL))
	if err != nil {
		t.Fatal(err)
	}
	var scripts []string
	d, err := daemon.New(daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
		Nft:      func(script string) error { scripts = append(scripts, script); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	return d, &scripts
}

func writeCountryFile(t *testing.T, stateDir string) {
	t.Helper()
	f, err := os.Create(filepath.Join(stateDir, "dbip-country-lite-"+now.UTC().Format("2006-01")+".csv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	fmt.Fprint(zw, dbipRows)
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
	}
	for _, tt := range tests {
		got := d.Decide(netip.MustParseAddr(tt.ip), now)
		if got.Allow != tt.allow || got.Reason != tt.reason {
			t.Errorf("Decide(%s) = %+v, want allow=%t reason=%q", tt.ip, got, tt.allow, tt.reason)
		}
	}

	wantBlock := nft.ReplaceSet("block", []netlist.Range{addrRange("192.0.2.0", "192.0.2.127"), addrRange("203.0.113.0", "203.0.113.255")})
	wantAllow := nft.ReplaceSet("allow", []netlist.Range{addrRange("192.0.2.128", "192.0.2.255"), addrRange("198.51.100.10", "198.51.100.10")})
	for _, want := range []string{wantBlock, wantAllow} {
		if !slices.Contains(*scripts, want) {
			t.Errorf("nft scripts %q lack %q", *scripts, want)
		}
	}
}

func TestCheckEndpoint(t *testing.T) {
	d, _ := refreshed(t, false)

	tests := []struct {
		name       string
		remoteAddr string
		ip         string
		status     int
		body       string
	}{
		{"blocked visitor via local proxy", "127.0.0.1:5555", "203.0.113.9", 403, "Access denied"},
		{"allowed visitor via local proxy", "127.0.0.1:5555", "198.51.100.11", 200, ""},
		{"header from a non-local peer is ignored", "192.0.2.50:5555", "203.0.113.9", 200, ""},
		{"no header", "127.0.0.1:5555", "", 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/check", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.ip != "" {
				req.Header.Set("X-Denyd-IP", tt.ip)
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
