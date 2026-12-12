package netlist_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/andriykohut/denyd/internal/netlist"
)

func rng(from, to, label string) netlist.Range {
	return netlist.Range{From: netip.MustParseAddr(from), To: netip.MustParseAddr(to), Label: label}
}

func TestDBIPLookup(t *testing.T) {
	csv := "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,DE\n"
	rs, err := netlist.ParseDBIP(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(rs) // NewTable accepts ranges in any order
	table := netlist.NewTable(rs)

	if table.Len() != 3 {
		t.Errorf("Len() = %d, want 3", table.Len())
	}
	tests := []struct {
		ip      string
		country string
		found   bool
	}{
		{"1.0.2.7", "CN", true},
		{"1.0.0.0", "AU", true},
		{"1.0.3.255", "CN", true},
		{"1.0.4.0", "", false},
		{"2001:db8::1", "DE", true},
		{"::ffff:1.0.2.7", "CN", true},
		{"9.9.9.9", "", false},
	}
	for _, tt := range tests {
		country, found := table.Lookup(netip.MustParseAddr(tt.ip))
		if country != tt.country || found != tt.found {
			t.Errorf("Lookup(%s) = %q, %v; want %q, %v", tt.ip, country, found, tt.country, tt.found)
		}
	}
}

func TestParseDBIPCorruptRow(t *testing.T) {
	tests := []struct {
		name, csv, wantLine string
	}{
		{"bad address", "1.0.0.0,1.0.0.255,AU\n1.0.1.0,not-an-ip,CN\n", "line 2"},
		{"missing field", "1.0.0.0,1.0.0.255\n", "line 1"},
		{"reversed range", "1.0.0.0,1.0.0.255,AU\n1.0.3.0,1.0.1.0,CN\n", "line 2"},
	}
	for _, tt := range tests {
		_, err := netlist.ParseDBIP(strings.NewReader(tt.csv))
		if err == nil || !strings.Contains(err.Error(), tt.wantLine) {
			t.Errorf("%s: err = %v, want an error naming %q", tt.name, err, tt.wantLine)
		}
	}
}

func TestParseListFormats(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []netlist.Range
	}{
		{
			"comments, CIDR and plain address",
			"# comment\n203.0.113.0/24 ; SBL1\n198.51.100.7\n\n",
			[]netlist.Range{rng("203.0.113.0", "203.0.113.255", "list"), rng("198.51.100.7", "198.51.100.7", "list")},
		},
		{
			"host bits are masked",
			"203.0.113.5/24\n2001:db8::1/32\n",
			[]netlist.Range{
				rng("203.0.113.0", "203.0.113.255", "list"),
				rng("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "list"),
			},
		},
		{
			"Spamhaus JSON with metadata line",
			`{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` + "\n" +
				`{"type":"metadata","timestamp":1700000000,"size":1,"records":1,"copyright":"(c) The Spamhaus Project SLU"}` + "\n",
			[]netlist.Range{rng("1.10.16.0", "1.10.31.255", "list")},
		},
		{"zone is dropped", "2001:db8::7%eth0\n", []netlist.Range{rng("2001:db8::7", "2001:db8::7", "list")}},
		{"HTML error page", "<html>error</html>", nil},
		{
			"line of 1 MiB",
			strings.Repeat("x", 1<<20) + "\n203.0.113.7\n",
			[]netlist.Range{rng("203.0.113.7", "203.0.113.7", "list")},
		},
	}
	for _, tt := range tests {
		got, err := netlist.ParseList(strings.NewReader(tt.input), "list")
		if err != nil {
			t.Errorf("%s: unexpected error %v", tt.name, err)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestStripReserved(t *testing.T) {
	in := []netlist.Range{
		rng("0.0.0.0", "0.255.255.255", "x"),
		rng("172.16.0.0", "172.31.255.255", "x"),
		rng("9.255.255.0", "10.0.0.255", "x"),
		rng("203.0.113.0", "203.0.113.255", "x"),
		rng("fc00::1", "fc00::1", "x"),
		rng("9.0.0.0", "11.255.255.255", "x"),
	}
	want := []netlist.Range{
		rng("9.255.255.0", "9.255.255.255", "x"),
		rng("203.0.113.0", "203.0.113.255", "x"),
		rng("9.0.0.0", "9.255.255.255", "x"),
		rng("11.0.0.0", "11.255.255.255", "x"),
	}
	if got := netlist.StripReserved(in); !slices.Equal(got, want) {
		t.Errorf("StripReserved = %v, want %v", got, want)
	}
}

func TestIsReserved(t *testing.T) {
	tests := map[string]bool{
		"127.0.0.1":        true,
		"fe80::1":          true,
		"::ffff:127.0.0.1": true,
		"203.0.113.9":      false,
		"2001:db8::1":      false,
	}
	for ip, want := range tests {
		if got := netlist.IsReserved(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsReserved(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestMerge(t *testing.T) {
	in := []netlist.Range{
		rng("2001:db8::", "2001:db8::5", "x"),
		rng("10.0.0.0", "10.0.0.9", "x"),
		rng("10.0.0.5", "10.0.0.20", "y"),
		rng("10.0.0.21", "10.0.0.30", "x"),
		rng("10.0.1.0", "10.0.1.0", "x"),
		rng("2001:db8::6", "2001:db8::9", "x"),
	}
	want := []netlist.Range{
		rng("10.0.0.0", "10.0.0.30", ""),
		rng("10.0.1.0", "10.0.1.0", ""),
		rng("2001:db8::", "2001:db8::9", ""),
	}
	if got := netlist.Merge(in); !slices.Equal(got, want) {
		t.Errorf("Merge = %v, want %v", got, want)
	}
}
