package daemon

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

func TestAllowHostnameRetriedAndKept(t *testing.T) {
	cfg, err := config.Parse([]byte(`
[allow]
hostnames = ["home.example.net"]
[countries]
block = ["XX"]
`))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	stateDir := t.TempDir()
	f, err := os.Create(filepath.Join(stateDir, "dbip-country-lite-"+t0.UTC().Format("2006-01")+".csv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	fmt.Fprint(zw, "203.0.113.0,203.0.113.255,XX\n")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{Config: cfg, StateDir: stateDir, Nft: func(string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.50")
	answers := []error{errors.New("no such host"), nil, errors.New("no such host")}
	lookups := 0
	d.lookup = func(context.Context, string) ([]netip.Addr, error) {
		err := answers[lookups]
		lookups++
		if err != nil {
			return nil, err
		}
		return []netip.Addr{ip}, nil
	}

	// Unresolved, the name is tried again on the next pass; once resolved, its
	// address survives a failed lookup.
	for _, step := range []struct {
		at     time.Duration
		reason string
	}{{0, "country:XX"}, {time.Minute, "allowlist"}, {2 * time.Minute, "allowlist"}, {7 * time.Minute, "allowlist"}} {
		at := t0.Add(step.at)
		if err := d.Refresh(t.Context(), at); err != nil {
			t.Fatal(err)
		}
		if got := d.Decide(ip, at); got.Reason != step.reason {
			t.Errorf("at %s: Decide = %+v, want reason %q", step.at, got, step.reason)
		}
	}
	if lookups != 3 {
		t.Errorf("lookup ran %d times, want 3", lookups)
	}
}
