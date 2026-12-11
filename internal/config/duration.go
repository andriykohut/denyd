package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that reads from text in Go syntax ("90s",
// "1h30m") and also with whole-number day and week suffixes ("30d", "1w").
type Duration time.Duration

// units is ordered largest first, which FormatDuration relies on.
var units = []struct {
	suffix string
	size   time.Duration
}{
	{"w", 7 * 24 * time.Hour},
	{"d", 24 * time.Hour},
	{"h", time.Hour},
	{"m", time.Minute},
	{"s", time.Second},
}

// UnmarshalText parses text such as "30d", "1w" or "1h30m". A number without a
// unit is an error, except "0".
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := parseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	for _, u := range units {
		if count, ok := strings.CutSuffix(s, u.suffix); ok {
			if n, err := strconv.Atoi(count); err == nil {
				return time.Duration(n) * u.size, nil
			}
		}
	}
	return time.ParseDuration(s)
}

// FormatDuration writes d with the largest of the units w, d, h, m and s that
// divides it exactly, so 168h becomes "1w" and 90m stays "90m". A duration
// that is not a whole number of seconds is written in Go syntax; zero is "0s".
func FormatDuration(d time.Duration) string {
	for _, u := range units {
		if d != 0 && d%u.size == 0 {
			return fmt.Sprintf("%d%s", d/u.size, u.suffix)
		}
	}
	return d.String()
}
