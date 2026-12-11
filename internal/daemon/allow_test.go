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

func TestAllowHostnameKeptOnLookupFailure(t *testing.T) {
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
	lookups := 0
	d.lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		if lookups > 1 {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.50")}, nil
	}
	ip := netip.MustParseAddr("203.0.113.50")

	for _, at := range []time.Time{t0, t0.Add(6 * time.Minute)} {
		if err := d.Refresh(t.Context(), at); err != nil {
			t.Fatal(err)
		}
		if got := d.Decide(ip, at); !got.Allow || got.Reason != "allowlist" {
			t.Errorf("at %s: Decide = %+v, want allow \"allowlist\"", at.Sub(t0), got)
		}
	}
	if lookups != 2 {
		t.Errorf("lookup ran %d times, want 2", lookups)
	}
}
