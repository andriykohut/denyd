package netlist

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// maxLineSize leaves room for the 1 MiB lines of Spamhaus JSON lists.
const maxLineSize = 2 << 20

// ParseDBIP reads DB-IP country rows of the form "from,to,CC", labelling each
// range with its country code. A row that does not parse fails the whole read
// with an error naming its line, so a corrupt download is never used.
func ParseDBIP(r io.Reader) ([]Range, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = 3
	var rs []Range
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return rs, nil
		}
		if err != nil {
			return nil, err
		}
		rng, err := dbipRange(row)
		if err != nil {
			line, _ := reader.FieldPos(0)
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		rs = append(rs, rng)
	}
}

func dbipRange(row []string) (Range, error) {
	from, err := netip.ParseAddr(row[0])
	if err != nil {
		return Range{}, err
	}
	to, err := netip.ParseAddr(row[1])
	if err != nil {
		return Range{}, err
	}
	from, to = from.WithZone(""), to.WithZone("")
	if from.Is4() != to.Is4() || to.Less(from) {
		return Range{}, fmt.Errorf("invalid range %s-%s", from, to)
	}
	return Range{from, to, row[2]}, nil
}

// ParseList reads a blocklist, labelling each range with label. A line is a
// plain address, a CIDR (host bits are masked off) or a Spamhaus JSON object
// with a "cidr" field. Text after # or ; is a comment. Lines that are none of
// these are skipped, so a response that is not a list, such as an HTML error
// page, gives no ranges and no error. The error is non-nil only if reading
// fails or a line is longer than 2 MiB.
func ParseList(r io.Reader, label string) ([]Range, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxLineSize)
	var rs []Range
	for scanner.Scan() {
		if rng, ok := parseListLine(scanner.Text(), label); ok {
			rs = append(rs, rng)
		}
	}
	return rs, scanner.Err()
}

func parseListLine(line, label string) (Range, bool) {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "{") {
		var object struct {
			CIDR string `json:"cidr"`
		}
		// Metadata objects have no cidr, so they fall through as unparseable.
		if json.Unmarshal([]byte(line), &object) != nil {
			return Range{}, false
		}
		line = object.CIDR
	}
	if prefix, err := netip.ParsePrefix(line); err == nil {
		return PrefixRange(prefix, label), true
	}
	if addr, err := netip.ParseAddr(line); err == nil {
		addr = addr.WithZone("")
		return Range{addr, addr, label}, true
	}
	return Range{}, false
}
