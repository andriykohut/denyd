package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TimeFormat is how a log line writes the time it was logged, in strptime
// directives such as "%d/%b/%Y:%H:%M:%S %z". "%s" is Unix seconds, with or
// without a fraction, and "%s%3N" Unix milliseconds; each must be the whole
// format. The zero value is an unset format.
type TimeFormat struct {
	text    string
	unix    time.Duration // the unit of a Unix time, or 0
	layouts []string      // Go layouts to try in turn, one per spelling of %z
	hasYear bool
}

// directives maps each supported directive to its Go layout. %d reads a
// space-padded day as strptime does, so syslog's "Dec  5" fits %b %d. %Z is
// left out: Go reads a zone name it does not know, such as CET, as UTC.
var directives = map[byte]string{
	'Y': "2006", 'y': "06", 'm': "01", 'd': "_2", 'e': "_2", 'j': "002",
	'b': "Jan", 'B': "January", 'a': "Mon", 'A': "Monday",
	'H': "15", 'I': "03", 'M': "04", 'S': "05", 'p': "PM",
	'T': "15:04:05", 'F': "2006-01-02", '%': "%",
}

// zoneLayouts are the spellings of %z that Parse accepts: Z or +01:00, +0100, +01.
var zoneLayouts = []string{"Z07:00", "Z0700", "Z07"}

// probe has no field that formats as the layout text that stands for it.
var probe = time.Date(1999, 11, 28, 10, 49, 58, 123456789, time.FixedZone("", -(9*3600+30*60)))

// UnmarshalText reads a format. An unsupported directive is an error, and so is
// literal text that Go would read as part of a time, such as a digit or "Jan".
func (f *TimeFormat) UnmarshalText(text []byte) error {
	s := string(text)
	*f = TimeFormat{text: s}
	switch s {
	case "%s":
		f.unix = time.Second
		return nil
	case "%s%3N":
		f.unix = time.Millisecond
		return nil
	}

	type piece struct {
		text          string
		literal, zone bool
	}
	var pieces []piece
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			pieces = append(pieces, piece{text: s[i : i+1], literal: true})
			continue
		}
		if i++; i == len(s) {
			return errors.New("time_format ends with %")
		}
		c := s[i]
		switch {
		case c == 'z':
			pieces = append(pieces, piece{zone: true})
		case c == 's' || c == 'N':
			return errors.New("time_format: %s and %s%3N must be the whole format")
		case directives[c] != "":
			pieces = append(pieces, piece{text: directives[c]})
		default:
			return fmt.Errorf("time_format: %%%c is not supported", c)
		}
		f.hasYear = f.hasYear || c == 'Y' || c == 'y' || c == 'F'
	}

	// shortcut: the format becomes a Go layout read by the standard library, so
	// literal text must not look like Go layout text; a strptime parser of our
	// own would lift that limit, if a real log ever needs it.
	// Formatting probe with the whole layout and piece by piece differs exactly
	// when Go reads some literal text, or two pieces together, as a time field.
	for _, zone := range zoneLayouts {
		var layout, want strings.Builder
		for _, p := range pieces {
			text := p.text
			if p.zone {
				text = zone
			}
			layout.WriteString(text)
			if p.literal {
				want.WriteString(text)
			} else {
				want.WriteString(probe.Format(text))
			}
		}
		if probe.Format(layout.String()) != want.String() {
			return fmt.Errorf("time_format %q: Go would read part of its literal text as a time; leave out digits and the words Jan, Mon, MST, PM and pm", s)
		}
		f.layouts = append(f.layouts, layout.String())
		if !slices.ContainsFunc(pieces, func(p piece) bool { return p.zone }) {
			break
		}
	}
	return nil
}

// String returns the format as written, or "" when it is unset.
func (f TimeFormat) String() string { return f.text }

// Parse returns the time that text, written in this format, stands for. A time
// with no zone is in the local zone. A time with no year is in now's year, or
// the year before when that would put it after now.
func (f TimeFormat) Parse(text string, now time.Time) (time.Time, error) {
	if f.unix != 0 {
		return f.parseUnix(text)
	}
	for _, layout := range f.layouts {
		t, err := time.ParseInLocation(layout, text, time.Local)
		if err != nil {
			continue
		}
		if !f.hasYear {
			t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
			if t.After(now) {
				t = t.AddDate(-1, 0, 0)
			}
		}
		return t, nil
	}
	return time.Time{}, f.mismatch(text)
}

func (f TimeFormat) parseUnix(text string) (time.Time, error) {
	whole, fraction, hasFraction := strings.Cut(text, ".")
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || hasFraction && f.unix != time.Second {
		return time.Time{}, f.mismatch(text)
	}
	if f.unix == time.Millisecond {
		return time.UnixMilli(n), nil
	}
	var ns uint64
	if hasFraction {
		// Nine digits of the fraction are nanoseconds; more are dropped.
		if ns, err = strconv.ParseUint((fraction + "000000000")[:9], 10, 64); err != nil {
			return time.Time{}, f.mismatch(text)
		}
	}
	return time.Unix(n, int64(ns)), nil
}

func (f TimeFormat) mismatch(text string) error {
	return fmt.Errorf("%q does not fit time_format %q", text, f.text)
}
