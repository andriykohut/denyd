// Package netlist holds IP range lists: parsing them, removing reserved space,
// merging overlaps and looking up the country of an address.
package netlist

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
)

// Range is an inclusive span of addresses of one IP family.
type Range struct {
	From, To netip.Addr
	Label    string
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
}

// IsReserved reports whether ip is private, loopback, link-local, multicast or
// otherwise not a public unicast address. The documentation ranges
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are not reserved.
func IsReserved(ip netip.Addr) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// StripReserved returns rs without any reserved address, splitting a range that
// partly overlaps reserved space.
func StripReserved(rs []Range) []Range {
	for _, p := range reserved {
		rs = subtract(rs, PrefixRange(p, ""))
	}
	return rs
}

func subtract(rs []Range, cut Range) []Range {
	var out []Range
	for _, r := range rs {
		if r.From.Is4() != cut.From.Is4() || r.To.Less(cut.From) || cut.To.Less(r.From) {
			out = append(out, r)
			continue
		}
		if r.From.Less(cut.From) {
			out = append(out, Range{r.From, cut.From.Prev(), r.Label})
		}
		if cut.To.Less(r.To) {
			out = append(out, Range{cut.To.Next(), r.To, r.Label})
		}
	}
	return out
}

// PrefixRange returns the range covering p, ignoring any host bits set in it.
func PrefixRange(p netip.Prefix, label string) Range {
	p = p.Masked()
	last := p.Addr().AsSlice()
	for bit := p.Bits(); bit < 8*len(last); bit++ {
		last[bit/8] |= 0x80 >> (bit % 8)
	}
	to, _ := netip.AddrFromSlice(last)
	return Range{p.Addr(), to, label}
}

// Merge returns the union of rs: sorted with IPv4 first, non-overlapping, with
// adjacent ranges joined. Labels are dropped.
func Merge(rs []Range) []Range {
	sorted := slices.SortedFunc(slices.Values(rs), func(a, b Range) int { return a.From.Compare(b.From) })
	var merged []Range
	for _, r := range sorted {
		if n := len(merged); n > 0 && (r.From.Compare(merged[n-1].To) <= 0 || r.From == merged[n-1].To.Next()) {
			if merged[n-1].To.Less(r.To) {
				merged[n-1].To = r.To
			}
			continue
		}
		merged = append(merged, Range{From: r.From, To: r.To})
	}
	return merged
}

type span[A any] struct {
	from, to A
	label    uint32
}

// Table maps addresses to the label of the range containing them. Ranges are
// stored as integers, so a table of every DB-IP country range stays small.
// A Table never changes after NewTable, so concurrent Lookups are safe.
type Table struct {
	v4     []span[uint32]
	v6     []span[[16]byte]
	labels []string
}

// NewTable builds a Table from rs, which may be in any order but must not
// overlap, as with DB-IP rows or Merge output.
func NewTable(rs []Range) *Table {
	t := &Table{}
	labelIDs := map[string]uint32{}
	for _, r := range rs {
		id, ok := labelIDs[r.Label]
		if !ok {
			id = uint32(len(t.labels))
			labelIDs[r.Label] = id
			t.labels = append(t.labels, r.Label)
		}
		if r.From.Is4() {
			t.v4 = append(t.v4, span[uint32]{number(r.From), number(r.To), id})
		} else {
			t.v6 = append(t.v6, span[[16]byte]{r.From.As16(), r.To.As16(), id})
		}
	}
	slices.SortFunc(t.v4, func(a, b span[uint32]) int { return cmp.Compare(a.from, b.from) })
	slices.SortFunc(t.v6, func(a, b span[[16]byte]) int { return compareV6(a.from, b.from) })
	return t
}

// Lookup returns the label of the range containing ip, or false if none does.
// An IPv4-mapped IPv6 address is looked up as the IPv4 address.
func (t *Table) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	var id uint32
	var found bool
	if ip.Is4() {
		id, found = find(t.v4, number(ip), cmp.Compare)
	} else {
		id, found = find(t.v6, ip.As16(), compareV6)
	}
	if !found {
		return "", false
	}
	return t.labels[id], true
}

func (t *Table) Len() int {
	return len(t.v4) + len(t.v6)
}

func find[A any](spans []span[A], ip A, compare func(a, b A) int) (label uint32, found bool) {
	i, exact := slices.BinarySearchFunc(spans, ip, func(s span[A], ip A) int { return compare(s.from, ip) })
	if !exact {
		i-- // the only candidate is the last range starting before ip
	}
	if i < 0 || compare(ip, spans[i].to) > 0 {
		return 0, false
	}
	return spans[i].label, true
}

func number(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

func compareV6(a, b [16]byte) int {
	return bytes.Compare(a[:], b[:])
}
