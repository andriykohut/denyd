package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/andriykohut/denyd/internal/config"
)

func exampleConfig(t *testing.T) *config.Config {
	t.Helper()
	data, err := os.ReadFile("../../examples/denyd.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExampleRulesMatchSampleLogs(t *testing.T) {
	cfg := exampleConfig(t)
	tests := []struct {
		rule, log string
		want      []string
		notWant   string
	}{
		{"ssh-failed-login", "sshd.jsonl", []string{
			// The ::ffff:203.0.113.9 line counts as 203.0.113.9.
			"203.0.113.9\t6 hits\treaches threshold (5 in 1h)\n",
			"2001:db8:1:2::/64\t3 hits\n",
			"192.0.2.30\t3 hits\n",
			"198.51.100.20\t2 hits\n",
			"203.0.113.50\t1 hit\n",
		}, "198.51.100.77"}, // an address inside crafted usernames
		{"caddy-auth-failures", "caddy.log", []string{
			"203.0.113.9\t11 hits\treaches threshold (10 in 5m)\n",
			"198.51.100.20\t2 hits\n",
		}, ""},
		{"nginx-auth-failures", "nginx.log", []string{
			"203.0.113.9\t11 hits\treaches threshold (10 in 5m)\n",
			"198.51.100.20\t2 hits\n",
		}, ""},
		{"caddy-secret-files", "caddy.log", []string{
			"203.0.113.66\t2 hits\treaches threshold (1)\n",
		}, "198.51.100.20"}, // a visitor's .well-known, Anubis, query string, config.json, forge and docs requests
		{"caddy-software-probes", "caddy.log", []string{
			"203.0.113.66\t3 hits\treaches threshold (2 in 1d)\n",
			"203.0.113.9\t1 hit\n",
			"198.51.100.20\t1 hit\n", // one old link to /index.php, not a .pl domain or a WordPress icon
		}, ""},
		{"nginx-secret-files", "nginx.log", []string{
			"203.0.113.66\t2 hits\treaches threshold (1)\n",
			"203.0.113.9\t1 hit\treaches threshold (1)\n",
		}, "198.51.100.20"}, // a visitor whose Referer holds /.git/config, and a forge's .env.example
		{"nginx-software-probes", "nginx.log", []string{
			"203.0.113.66\t4 hits\treaches threshold (2 in 1d)\n",
			"198.51.100.20\t1 hit\n", // not Odoo's /xmlrpc API or a webmail icon
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			f, err := os.Open("../../testdata/" + tt.log)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()

			var out strings.Builder
			if err := runTest(cfg, tt.rule, f, &out); err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out.String())
				}
			}
			// Each output line starts with the address a match was counted for.
			if tt.notWant != "" && strings.Contains("\n"+out.String(), "\n"+tt.notWant+"\t") {
				t.Errorf("output counts a match for %s:\n%s", tt.notWant, out.String())
			}
		})
	}
}

func TestUnknownRule(t *testing.T) {
	err := runTest(exampleConfig(t), "nope", strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), `no rule "nope"`) {
		t.Errorf("error = %v, want no rule \"nope\"", err)
	}
}

func testConfig(t *testing.T, rule string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte("[[rule]]\nname = \"r\"\nwithin = \"10m\"\nban = \"1h\"\n" + rule))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestWithinIsApplied(t *testing.T) {
	cfg := testConfig(t, `source = "journald"`+"\n"+`regex = 'from (?P<ip>\S+)'`+"\nhits = 5")
	var log strings.Builder
	entry := func(ip string, minute int64) {
		fmt.Fprintf(&log, `{"MESSAGE":"from %s","__REALTIME_TIMESTAMP":"%d"}`+"\n", ip, (1797066840+minute*60)*1e6)
	}
	// Five hits over an hour, the last written first: never 5 within 10m.
	for _, minute := range []int64{60, 0, 15, 30, 45} {
		entry("203.0.113.9", minute)
	}
	for _, minute := range []int64{3, 0, 4, 1, 2} {
		entry("203.0.113.66", minute)
	}

	var out strings.Builder
	if err := runTest(cfg, "r", strings.NewReader(log.String()), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"203.0.113.66\t5 hits\treaches threshold (5 in 10m)\n", "203.0.113.9\t5 hits\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRuleWithoutTime(t *testing.T) {
	const rule = `source = "/var/log/x.log"` + "\n" + `regex = '^(?P<ip>\S+)'` + "\n"
	const log = "203.0.113.9 a\n203.0.113.9 b\n"

	var out strings.Builder
	if err := runTest(testConfig(t, rule+"hits = 2"), "r", strings.NewReader(log), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "203.0.113.9\t2 hits\treaches threshold (2)\n") ||
		!strings.HasSuffix(out.String(), "\n\nwithin (10m) not applied: r has no time\n") {
		t.Errorf("output:\n%s", out.String())
	}

	out.Reset()
	if err := runTest(testConfig(t, rule+"hits = 1"), "r", strings.NewReader(log), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "not applied") {
		t.Errorf("a one-hit rule says within was not applied:\n%s", out.String())
	}
}

func TestUnreadableTime(t *testing.T) {
	cfg := testConfig(t, `source = "/var/log/x.log"`+"\n"+`regex = '^(?P<ip>\S+) (?P<time>\S+)'`+"\n"+`time_format = "%Y-%m-%d"`+"\nhits = 2")
	err := runTest(cfg, "r", strings.NewReader("203.0.113.9 yesterday\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), "%Y-%m-%d") {
		t.Errorf("error = %v, want one naming line 1 and the format", err)
	}
}
