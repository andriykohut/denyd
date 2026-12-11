package match_test

import (
	"regexp"
	"testing"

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
			m, err := match.New(c.rule)
			if err != nil {
				t.Fatal(err)
			}
			ip, ok := m.Match(match.Parse([]byte(c.line)))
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
