package netlist_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/netlist"
)

const twoRanges = "203.0.113.0/24\n198.51.100.0/24\n"

func parseList(r io.Reader) ([]netlist.Range, error) { return netlist.ParseList(r, "test") }

func serve(t *testing.T, status int, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func existingCopy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRefreshDownloadsMissingEmptyOrFutureFile(t *testing.T) {
	url := serve(t, 200, []byte(twoRanges))
	future := existingCopy(t, "192.0.2.0/24\n")
	inAnHour := time.Now().Add(time.Hour)
	if err := os.Chtimes(future, inAnHour, inAnHour); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{filepath.Join(t.TempDir(), "lists", "list.txt"), existingCopy(t, ""), future} {
		rs, err := netlist.Refresh(t.Context(), http.DefaultClient, url, path, 24*time.Hour, parseList)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 2 {
			t.Errorf("%s: got %d ranges, want the 2 downloaded", path, len(rs))
		}
		if got, _ := os.ReadFile(path); string(got) != twoRanges {
			t.Errorf("%s: stored %q, want the download", path, got)
		}
	}
}

func TestRefreshKeepsCopyOnHTMLErrorPage(t *testing.T) {
	url := serve(t, 200, []byte("<html>oops</html>"))
	path := existingCopy(t, twoRanges)

	rs, err := netlist.Refresh(t.Context(), http.DefaultClient, url, path, time.Nanosecond, parseList)
	if err == nil {
		t.Error("want an error for a download with no ranges")
	}
	if len(rs) != 2 {
		t.Errorf("got %d ranges, want the existing 2", len(rs))
	}
	if got, _ := os.ReadFile(path); string(got) != twoRanges {
		t.Errorf("existing copy was replaced by %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("directory has %d entries, want only the existing copy", len(entries))
	}
}

func TestRefreshKeepsCopyOnShrink(t *testing.T) {
	url := serve(t, 200, []byte("203.0.113.0/24\n"))
	path := existingCopy(t, "198.51.100.0/24\n192.0.2.0/24\n203.0.113.0/25\n203.0.113.128/25\n")

	rs, err := netlist.Refresh(t.Context(), http.DefaultClient, url, path, time.Nanosecond, parseList)
	if err == nil {
		t.Error("want an error for a download that lost most of the ranges")
	}
	if len(rs) != 4 {
		t.Errorf("got %d ranges, want the existing 4", len(rs))
	}
}

func TestRefreshKeepsCopyOn404(t *testing.T) {
	url := serve(t, 404, []byte(twoRanges))
	path := existingCopy(t, twoRanges)

	rs, err := netlist.Refresh(t.Context(), http.DefaultClient, url, path, time.Nanosecond, parseList)
	if err == nil {
		t.Error("want an error for a 404")
	}
	if len(rs) != 2 {
		t.Errorf("got %d ranges, want the existing 2", len(rs))
	}
}

func TestRefreshSkipsFreshFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a fresh file must not be downloaded again")
	}))
	t.Cleanup(srv.Close)
	path := existingCopy(t, twoRanges)

	rs, err := netlist.Refresh(t.Context(), http.DefaultClient, srv.URL, path, 24*time.Hour, parseList)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Errorf("got %d ranges, want 2", len(rs))
	}
}

func TestRefreshGzip(t *testing.T) {
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	zw.Write([]byte("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n"))
	zw.Close()
	url := serve(t, 200, body.Bytes())
	path := filepath.Join(t.TempDir(), "dbip.csv.gz")
	want := []netlist.Range{rng("1.0.0.0", "1.0.0.255", "AU"), rng("1.0.1.0", "1.0.3.255", "CN")}

	got, err := netlist.Refresh(t.Context(), http.DefaultClient, url, path, 0, netlist.ParseDBIP)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("download: got %v, %v; want %v", got, err, want)
	}
	got, err = netlist.Refresh(t.Context(), http.DefaultClient, url, path, 0, netlist.ParseDBIP)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("stored copy: got %v, %v; want %v", got, err, want)
	}
}

func TestDBIPURL(t *testing.T) {
	got := netlist.DBIPURL(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	want := "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz"
	if got != want {
		t.Errorf("DBIPURL = %q, want %q", got, want)
	}
}
