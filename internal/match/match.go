// Package match turns one log record into the address a rule blames for it.
package match

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/andriykohut/denyd/internal/config"
)

// Line is one log record. Fields is nil unless Raw is a JSON object.
type Line struct {
	Raw    []byte
	Fields map[string]any
}

// Parse never fails: text that is not a valid JSON object, malformed JSON
// included, gives a Line with nil Fields.
func Parse(raw []byte) Line {
	line := Line{Raw: raw}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		var fields map[string]any
		if json.Unmarshal(raw, &fields) == nil {
			line.Fields = fields
		}
	}
	return line
}

type Matcher struct {
	rule    config.Rule
	regex   *regexp.Regexp // nil when the rule reads the address from a JSON field
	ipGroup int
}

func New(r config.Rule) (*Matcher, error) {
	m := &Matcher{rule: r}
	if r.Regex != "" {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		m.regex, m.ipGroup = re, re.SubexpIndex("ip")
	}
	return m, nil
}

// Match returns the address the rule finds in l, or false when the line does
// not match the rule or the text found is not an IP address. An IPv4-mapped
// IPv6 address is returned as the IPv4 address, so one host is counted once.
func (m *Matcher) Match(l Line) (netip.Addr, bool) {
	text, ok := m.addressText(l)
	if !ok {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (m *Matcher) addressText(l Line) (string, bool) {
	switch {
	case m.rule.Source == "journald":
		return m.fromJournal(l)
	case m.regex != nil:
		return m.fromRegex(string(l.Raw))
	default:
		return m.fromField(l)
	}
}

func (m *Matcher) fromJournal(l Line) (string, bool) {
	if m.rule.Unit != "" && l.Fields["_SYSTEMD_UNIT"] != m.rule.Unit {
		return "", false
	}
	if !m.whenHolds(l.Fields) {
		return "", false
	}
	message, ok := l.Fields["MESSAGE"].(string)
	if !ok {
		return "", false
	}
	return m.fromRegex(message)
}

func (m *Matcher) fromField(l Line) (string, bool) {
	if !m.whenHolds(l.Fields) {
		return "", false
	}
	text, ok := lookup(l.Fields, m.rule.IP).(string)
	return text, ok
}

func (m *Matcher) fromRegex(text string) (string, bool) {
	groups := m.regex.FindStringSubmatch(text)
	if groups == nil {
		return "", false
	}
	return groups[m.ipGroup], true
}

func (m *Matcher) whenHolds(fields map[string]any) bool {
	for path, condition := range m.rule.When {
		if !satisfies(lookup(fields, path), condition) {
			return false
		}
	}
	return true
}

// lookup follows a dotted path through nested JSON objects and returns nil
// when any step is missing.
func lookup(fields map[string]any, path string) any {
	var current any = fields
	for key := range strings.SplitSeq(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[key]
	}
	return current
}

func satisfies(value any, c config.Condition) bool {
	if c.Regex != nil {
		text, ok := value.(string)
		return ok && c.Regex.MatchString(text)
	}
	for _, want := range c.Values {
		if equal(value, want) {
			return true
		}
	}
	return false
}

// equal reports whether a decoded JSON value equals a decoded TOML value. A
// JSON number (float64) equals a TOML integer or float of the same value.
func equal(got, want any) bool {
	switch w := want.(type) {
	case int64:
		return got == float64(w)
	case float64, string, bool:
		return got == w
	}
	return false
}
