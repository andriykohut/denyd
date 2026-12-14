package main

import (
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
			"203.0.113.9\t6 hits\treaches threshold (5)\n",
			"2001:db8:1:2::/64\t3 hits\n",
			"192.0.2.30\t3 hits\n",
			"198.51.100.20\t2 hits\n",
			"203.0.113.50\t1 hit\n",
		}, "198.51.100.77"}, // an address inside crafted usernames
		{"caddy-auth-failures", "caddy.log", []string{
			"203.0.113.9\t11 hits\treaches threshold (10)\n",
			"198.51.100.20\t2 hits\n",
		}, ""},
		{"nginx-auth-failures", "nginx.log", []string{
			"203.0.113.9\t11 hits\treaches threshold (10)\n",
			"198.51.100.20\t2 hits\n",
		}, ""},
		{"caddy-secret-files", "caddy.log", []string{
			"203.0.113.66\t2 hits\treaches threshold (1)\n",
		}, "198.51.100.20"}, // a visitor's .well-known, Anubis, query string, config.json, forge and docs requests
		{"caddy-software-probes", "caddy.log", []string{
			"203.0.113.66\t3 hits\treaches threshold (2)\n",
			"203.0.113.9\t1 hit\n",
			"198.51.100.20\t1 hit\n", // one old link to /index.php, not a .pl domain or a WordPress icon
		}, ""},
		{"nginx-secret-files", "nginx.log", []string{
			"203.0.113.66\t2 hits\treaches threshold (1)\n",
			"203.0.113.9\t1 hit\treaches threshold (1)\n",
		}, "198.51.100.20"}, // a visitor whose Referer holds /.git/config, and a forge's .env.example
		{"nginx-software-probes", "nginx.log", []string{
			"203.0.113.66\t4 hits\treaches threshold (2)\n",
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
