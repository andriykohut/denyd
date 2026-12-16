package config_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

const day = 24 * time.Hour

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func TestParseValidConfig(t *testing.T) {
	cfg, err := config.Parse([]byte(`
[allow]
addresses = ["192.0.2.10", "198.51.100.0/24"]
[[rule]]
name = "ssh"
source = "journald"
unit = "ssh.service"
regex = 'Failed password for .* from (?P<ip>\S+)'
hits = 5
within = "10m"
ban = ["1h", "1d", "1w"]
[[rule]]
name = "caddy-401"
source = "/var/log/caddy/access.log"
ip = "request.client_ip"
when = { status = [401, 403], "request.uri" = { regex = '^/login' } }
hits = 10
within = "5m"
ban = "1h"
`))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, "ForgetAfter", cfg.ForgetAfter, config.Duration(30*day))
	expect(t, "HTTP.Listen", cfg.HTTP.Listen, "127.0.0.1:9737")
	expect(t, "Notify.Body", cfg.Notify.Body, "{message}")
	expect(t, "rule 0 ban", cfg.Rules[0].Ban, config.Ladder{time.Hour, day, 7 * day})
	expect(t, "rule 1 ban", cfg.Rules[1].Ban, config.Ladder{time.Hour})
	expect(t, "rule 1 status", cfg.Rules[1].When["status"].Values, []any{int64(401), int64(403)})
	if !cfg.Rules[1].When["request.uri"].Regex.MatchString("/login/x") {
		t.Error("request.uri condition does not match /login/x")
	}
	expect(t, "AllowPrefixes", cfg.AllowPrefixes, []netip.Prefix{
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("198.51.100.0/24"),
	})
}

func TestParseAppliesListDefault(t *testing.T) {
	cfg, err := config.Parse([]byte("[[blocklist]]\nurl = \"https://example.net/list.txt\""))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "Every", cfg.Blocklists[0].Every, config.Duration(day))
}

func rule(lines string) string {
	return "[[rule]]\nname = \"r\"\nsource = \"/var/log/x.log\"\nhits = 5\nwithin = \"10m\"\nban = \"1h\"\n" + lines
}

func journald(lines string) string {
	return "[[rule]]\nname = \"r\"\nsource = \"journald\"\nhits = 5\nwithin = \"10m\"\nban = \"1h\"\n" + lines
}

func TestParseRejects(t *testing.T) {
	const ipRegex = `regex = '(?P<ip>\S+)'`
	cases := map[string]struct{ config, wantError string }{
		"unknown key":                 {"[[rule]]\nnmae = \"x\"", "unknown"},
		"regex without ip group":      {rule(`regex = 'from (\S+)'`), `named group "ip"`},
		"invalid regex":               {rule(`regex = '(?P<ip>'`), "regex"},
		"file rule with both":         {rule(ipRegex + "\nip = \"a\""), "either regex or ip"},
		"file rule with neither":      {rule(""), "either regex or ip"},
		"journald rule without regex": {journald(`ip = "a"`), "regex"},
		"text rule with when":         {rule(ipRegex + "\nwhen = { a = 1 }"), "when"},
		"unless as a single table":    {rule(`ip = "a"` + "\nunless = { a = 1 }"), `last key "rule.unless"`},
		"empty unless entry":          {rule(`ip = "a"` + "\nunless = [{}]"), "unless: an entry with no conditions"},
		"text rule with unless":       {rule(ipRegex + "\nunless = [{ a = 1 }]"), "unless is only for journald rules and rules with ip"},
		"unit on file rule":           {rule(ipRegex + "\nunit = \"ssh.service\""), "unit"},
		"relative source":             {strings.Replace(rule(ipRegex), "/var/log/x.log", "x.log", 1), "source"},
		"missing ban":                 {"[[rule]]\nname = \"r\"\nsource = \"journald\"\nregex = '(?P<ip>\\S+)'\nhits = 5\nwithin = \"10m\"", "ban"},
		"zero-length ban":             {"[[rule]]\nname = \"r\"\nsource = \"journald\"\nregex = '(?P<ip>\\S+)'\nhits = 5\nwithin = \"10m\"\nban = [\"1h\", \"0s\"]", "ban"},
		"zero hits":                   {strings.Replace(rule(ipRegex), "hits = 5", "hits = 0", 1), "hits"},
		"bad duration":                {strings.Replace(rule(ipRegex), "\"10m\"", "\"10 minutes\"", 1), "duration"},
		"negative duration":           {strings.Replace(rule(ipRegex), "\"10m\"", "\"-1d\"", 1), `"-1d": must not be negative`},
		"negative Go duration":        {strings.Replace(rule(ipRegex), "\"10m\"", "\"-90s\"", 1), `"-90s": must not be negative`},
		"duration too large":          {strings.Replace(rule(ipRegex), `ban = "1h"`, `ban = "300000d"`, 1), `"300000d": too large`},
		"notify url not http":         {"[notify]\nurl = \"ntfy.example.net/denyd\"", "notify.url"},
		"unnamed rule":                {strings.Replace(rule(ipRegex), "name = \"r\"", "name = \"\"", 1), "name"},
		"duplicate rule name":         {rule(ipRegex) + "\n" + rule(ipRegex), "duplicate"},
		"blocklist too often":         {"[[blocklist]]\nurl = \"https://x\"\nevery = \"30m\"", "at least 1h"},
		"never_block list not http":   {"[[never_block]]\nurl = \"ftp://x/list\"", "never_block"},
		"bad country":                 {"[countries]\nblock = [\"china\"]", "country"},
		"bad allow address":           {"[allow]\naddresses = [\"192.0.2.999\"]", "192.0.2.999"},
		"listen without port":         {"[http]\nlisten = \"localhost\"", "http.listen"},
		"listen with relative socket": {"[http]\nlisten = \"unix:http.sock\"", "http.listen"},
		"time field without format":   {rule(`ip = "a"` + "\ntime = \"ts\""), "needs time_format"},
		"time group without format":   {rule(`regex = '(?P<ip>\S+) (?P<time>\S+)'`), "needs time_format"},
		"format without time":         {rule(ipRegex + "\ntime_format = \"%s\""), "time_format needs a time"},
		"time field on regex rule":    {rule(ipRegex + "\ntime = \"ts\"\ntime_format = \"%s\""), "time is only for rules with ip"},
		"time group on journald rule": {journald(`regex = '(?P<ip>\S+) (?P<time>\S+)'` + "\ntime_format = \"%s\""), "journal"},
		"zone name directive":         {rule(`ip = "a"` + "\ntime = \"ts\"\ntime_format = \"%d %b %Y %Z\""), "%Z"},
		"digit in literal text":       {rule(`ip = "a"` + "\ntime = \"ts\"\ntime_format = \"%Y 1\""), "literal"},
		"fraction in literal text":    {rule(`ip = "a"` + "\ntime = \"ts\"\ntime_format = \"%Y-%m-%d v.0 %H:%M:%S\""), "literal"},
		"unix time with more":         {rule(`ip = "a"` + "\ntime = \"ts\"\ntime_format = \"%s %z\""), "%s"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := config.Parse([]byte(tc.config))
			if err == nil {
				t.Fatal("Parse accepted the config")
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("error %q does not contain %q", err, tc.wantError)
			}
		})
	}
}

func TestParseAcceptsUnixSocketListen(t *testing.T) {
	cfg, err := config.Parse([]byte("[http]\nlisten = \"unix:/run/denyd/http.sock\""))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "HTTP.Listen", cfg.HTTP.Listen, "unix:/run/denyd/http.sock")
}

func TestDurationSyntax(t *testing.T) {
	cases := []struct {
		text      string
		want      time.Duration
		formatted string
	}{
		{"90s", 90 * time.Second, "90s"},
		{"10m", 10 * time.Minute, "10m"},
		{"1h30m", 90 * time.Minute, "90m"},
		{"30d", 30 * day, "30d"},
		{"1w", 7 * day, "1w"},
		{"168h", 7 * day, "1w"},
		{"36h", 36 * time.Hour, "36h"},
	}
	for _, tc := range cases {
		var d config.Duration
		if err := d.UnmarshalText([]byte(tc.text)); err != nil {
			t.Errorf("%q: %v", tc.text, err)
			continue
		}
		expect(t, tc.text, time.Duration(d), tc.want)
		expect(t, "format of "+tc.text, config.FormatDuration(time.Duration(d)), tc.formatted)
	}
}

func TestTimeFormat(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	newYear := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	utc := time.Date(2026, 12, 12, 9, 14, 1, 0, time.UTC)
	local := time.Date(2026, 12, 12, 9, 14, 1, 0, time.Local)
	cases := []struct {
		format, text string
		now          time.Time
		want         time.Time
	}{
		{"%d/%b/%Y:%H:%M:%S %z", "12/Dec/2026:09:14:01 +0000", now, utc},
		{"%Y-%m-%dT%H:%M:%S%z", "2026-12-12T09:14:01Z", now, utc},
		{"%Y-%m-%dT%H:%M:%S%z", "2026-12-12T10:14:01+01:00", now, utc},
		{"%Y/%m/%d %H:%M:%S", "2026/12/12 09:14:01", now, local},
		{"%d/%b/%Y:%H:%M:%S", "12/Dec/2026:09:14:01.123", now, local.Add(123 * time.Millisecond)},
		{"%s", "1797066841.5", now, time.Unix(1797066841, 5e8)},
		{"%s%3N", "1797066841500", now, time.Unix(1797066841, 5e8)},
		{"%b %e %H:%M:%S", "Dec 31 23:59:59", newYear, time.Date(2026, 12, 31, 23, 59, 59, 0, time.Local)},
		{"%b %e %H:%M:%S", "Jan  1 00:00:01", newYear, time.Date(2027, 1, 1, 0, 0, 1, 0, time.Local)},
		{"%b %d %H:%M:%S", "Dec  5 09:14:01", now, time.Date(2026, 12, 5, 9, 14, 1, 0, time.Local)},
	}
	for _, tc := range cases {
		var f config.TimeFormat
		if err := f.UnmarshalText([]byte(tc.format)); err != nil {
			t.Errorf("%q: %v", tc.format, err)
			continue
		}
		got, err := f.Parse(tc.text, tc.now)
		if err != nil {
			t.Errorf("%q with %q: %v", tc.text, tc.format, err)
		} else if !got.Equal(tc.want) {
			t.Errorf("%q with %q = %v, want %v", tc.text, tc.format, got, tc.want)
		}
	}

	var f config.TimeFormat
	if err := f.UnmarshalText([]byte(cases[0].format)); err != nil {
		t.Fatal(err)
	}
	_, err := f.Parse("yesterday", now)
	if err == nil || !strings.Contains(err.Error(), "yesterday") || !strings.Contains(err.Error(), cases[0].format) {
		t.Errorf("error = %v, want one naming the text and the format", err)
	}
}

func TestLoadRefusesUnsafeFiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the file would be owned by root")
	}
	cases := map[string]struct {
		mode      os.FileMode
		wantError string
	}{
		"not owned by root":        {0o600, "owned by root"},
		"writable by group/others": {0o666, "writable"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "denyd.toml")
			if err := os.WriteFile(path, nil, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil { // WriteFile applies the umask
				t.Fatal(err)
			}
			_, err := config.Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("Load error = %v, want one containing %q", err, tc.wantError)
			}
		})
	}
}
