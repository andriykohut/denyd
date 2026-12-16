package match_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/match"
)

func TestMatch(t *testing.T) {
	ssh := config.Rule{Name: "ssh", Source: "journald", Unit: "ssh.service",
		Regex: `Failed password for .* from (?P<ip>\S+)`}
	sshPriority := config.Rule{Name: "ssh-priority", Source: "journald",
		Regex: `Failed password for .* from (?P<ip>\S+)`,
		When:  config.Conditions{"PRIORITY": {Values: []any{"5"}}}}
	caddy := config.Rule{Name: "c", Source: "/x.log", IP: "request.client_ip",
		When: config.Conditions{"status": {Values: []any{int64(401)}},
			"request.host": {Values: []any{"auth.example.com"}}}}
	caddyAnyStatus := config.Rule{Name: "c-any", Source: "/x.log", IP: "request.client_ip",
		When: config.Conditions{"status": {Values: []any{int64(401), float64(403)}}}}
	caddyHostRegex := config.Rule{Name: "c-host", Source: "/x.log", IP: "request.client_ip",
		When: config.Conditions{"request.host": {Regex: regexp.MustCompile(`\.example\.com$`)}}}
	caddyStatusRegex := config.Rule{Name: "c-status", Source: "/x.log", IP: "request.client_ip",
		When: config.Conditions{"status": {Regex: regexp.MustCompile(`^401$`)}}}
	nginx := config.Rule{Name: "n", Source: "/n.log", Regex: `^(?P<ip>\S+) .* "POST /login[^"]*" 401 `}

	cases := []struct {
		name string
		rule config.Rule
		line string
		want string // "" means no match
	}{
		{"journald unit and message match", ssh,
			`{"_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Failed password for root from 203.0.113.9 port 22 ssh2"}`, "203.0.113.9"},
		{"journald other unit", ssh,
			`{"_SYSTEMD_UNIT":"cron.service","MESSAGE":"Failed password for root from 203.0.113.9 port 22 ssh2"}`, ""},
		{"journald IPv4-mapped IPv6 is the IPv4 address", ssh,
			`{"_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Failed password for root from ::ffff:203.0.113.9 port 22 ssh2"}`, "203.0.113.9"},
		{"journald message that is not a string", ssh,
			`{"_SYSTEMD_UNIT":"ssh.service","MESSAGE":[70,97,105,108]}`, ""},
		{"journald when holds", sshPriority,
			`{"PRIORITY":"5","MESSAGE":"Failed password for root from 203.0.113.9 port 22 ssh2"}`, "203.0.113.9"},
		{"journald when fails", sshPriority,
			`{"PRIORITY":"6","MESSAGE":"Failed password for root from 203.0.113.9 port 22 ssh2"}`, ""},
		{"json when holds and IPv6 path", caddy,
			`{"status":401,"request":{"host":"auth.example.com","client_ip":"2001:db8::7"}}`, "2001:db8::7"},
		{"json when status differs", caddy,
			`{"status":200,"request":{"host":"auth.example.com","client_ip":"2001:db8::7"}}`, ""},
		{"json when field missing", caddy,
			`{"status":401,"request":{"client_ip":"2001:db8::7"}}`, ""},
		{"json IPv6 zone is dropped", caddy,
			`{"status":401,"request":{"host":"auth.example.com","client_ip":"2001:db8::7%x;flush ruleset"}}`, "2001:db8::7"},
		{"json value is not an IP", caddy,
			`{"status":401,"request":{"host":"auth.example.com","client_ip":"not-an-ip"}}`, ""},
		{"json rule on a plain text line", caddy, `401 auth.example.com 2001:db8::7`, ""},
		{"json when lists any of several values", caddyAnyStatus,
			`{"status":403,"request":{"client_ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"json when regex on a string field", caddyHostRegex,
			`{"request":{"host":"auth.example.com","client_ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"json when regex on a number field", caddyStatusRegex,
			`{"status":401,"request":{"client_ip":"192.0.2.1"}}`, ""},
		{"text regex", nginx,
			`198.51.100.4 - - [10/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 12 "-" "curl"`, "198.51.100.4"},
		{"text no match", nginx, `not json and no match`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ip, ok := match.New(c.rule).Match(match.Parse([]byte(c.line)))
			got := ""
			if ok {
				got = ip.String()
			}
			if got != c.want {
				t.Errorf("Match(%s) = %q, want %q", c.line, got, c.want)
			}
		})
	}
}

func TestMatchUnless(t *testing.T) {
	caddy := parseRule(t, `source = "/x.log"
ip = "request.client_ip"
when = { status = 401 }
unless = [
  { "request.host" = "perses.example.com", "request.uri" = { regex = '^/proxy/' } },
  { "request.host" = "wiki.example.com", "request.uri" = { regex = '^/api/' } },
]`)
	subTables := parseRule(t, `source = "/x.log"
ip = "request.client_ip"
[[rule.unless]]
"request.uri" = { regex = '^/proxy/' }`)
	ssh := parseRule(t, `source = "journald"
regex = 'from (?P<ip>\S+)'
unless = [{ _HOSTNAME = "lab" }]`)

	cases := []struct {
		name string
		rule config.Rule
		line string
		want string // "" means the line does not count
	}{
		{"first entry excludes", caddy, `{"status":401,"request":{"host":"perses.example.com","uri":"/proxy/q","client_ip":"192.0.2.1"}}`, ""},
		{"second entry excludes", caddy, `{"status":401,"request":{"host":"wiki.example.com","uri":"/api/x","client_ip":"192.0.2.1"}}`, ""},
		{"other path on an excluded host counts", caddy, `{"status":401,"request":{"host":"perses.example.com","uri":"/api/login","client_ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"host of one entry and path of the other counts", caddy, `{"status":401,"request":{"host":"wiki.example.com","uri":"/proxy/q","client_ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"missing field counts", caddy, `{"status":401,"request":{"uri":"/proxy/q","client_ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"sub-table syntax excludes", subTables, `{"request":{"uri":"/proxy/q","client_ip":"192.0.2.1"}}`, ""},
		{"journald entry excluded", ssh, `{"_HOSTNAME":"lab","MESSAGE":"from 203.0.113.9"}`, ""},
		{"journald entry counts", ssh, `{"_HOSTNAME":"web","MESSAGE":"from 203.0.113.9"}`, "203.0.113.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ip, ok := match.New(c.rule).Match(match.Parse([]byte(c.line)))
			got := ""
			if ok {
				got = ip.String()
			}
			if got != c.want {
				t.Errorf("Match(%s) = %q, want %q", c.line, got, c.want)
			}
		})
	}
}

func parseRule(t *testing.T, lines string) config.Rule {
	t.Helper()
	cfg, err := config.Parse([]byte("[[rule]]\nname = \"r\"\nhits = 5\nwithin = \"10m\"\nban = \"1h\"\n" + lines))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Rules[0]
}

func TestTime(t *testing.T) {
	ssh := parseRule(t, `source = "journald"`+"\n"+`regex = 'from (?P<ip>\S+)'`)
	caddy := parseRule(t, `source = "/x.log"`+"\n"+`ip = "ip"`+"\n"+`time = "ts"`+"\n"+`time_format = "%s"`)
	nginx := parseRule(t, `source = "/n.log"`+"\n"+`regex = '^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\]'`+"\n"+`time_format = "%d/%b/%Y:%H:%M:%S %z"`)
	untimed := parseRule(t, `source = "/n.log"`+"\n"+`regex = '^(?P<ip>\S+)'`)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	half := time.Unix(1797066841, 5e8)

	cases := []struct {
		name string
		rule config.Rule
		line string
		want time.Time // zero means an error
	}{
		{"journal entry", ssh, `{"MESSAGE":"from 203.0.113.9","__REALTIME_TIMESTAMP":"1797066841500000"}`, half},
		{"journal entry without its time", ssh, `{"MESSAGE":"from 203.0.113.9"}`, time.Time{}},
		{"json number", caddy, `{"ip":"203.0.113.9","ts":1797066841.5}`, half},
		{"json string", caddy, `{"ip":"203.0.113.9","ts":"1797066841.5"}`, half},
		{"json boolean", caddy, `{"ip":"203.0.113.9","ts":true}`, time.Time{}},
		{"json field missing", caddy, `{"ip":"203.0.113.9"}`, time.Time{}},
		{"text group", nginx, `203.0.113.9 - - [12/Dec/2026:09:14:01 +0000] "POST /login HTTP/1.1" 401 172 "-" "curl"`,
			time.Date(2026, 12, 12, 9, 14, 1, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := match.New(c.rule)
			if !m.Timed() {
				t.Fatal("Timed() = false")
			}
			got, err := m.Time(match.Parse([]byte(c.line)), now)
			if c.want.IsZero() {
				if err == nil {
					t.Errorf("Time = %v, want an error", got)
				}
				return
			}
			if err != nil || !got.Equal(c.want) {
				t.Errorf("Time = %v, %v; want %v", got, err, c.want)
			}
		})
	}
	if match.New(untimed).Timed() {
		t.Error("a rule with no time is Timed")
	}
}
