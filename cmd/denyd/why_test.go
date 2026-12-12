package main

import (
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/daemon"
)

func TestWhyText(t *testing.T) {
	since := time.Date(2026, 12, 12, 9, 14, 13, 0, time.Local)
	bySSH := daemon.BanView{IP: "203.0.113.9", Rule: "ssh", Since: since, Expires: since.Add(24 * time.Hour), Step: 2}
	bySSH64 := bySSH
	bySSH64.IP = "2001:db8:1:2::/64"

	tests := []struct {
		name string
		why  daemon.WhyView
		want string
	}{
		{"not blocked", daemon.WhyView{IP: "198.51.100.11"}, "198.51.100.11 is not blocked\n"},
		{"blocked for several reasons", daemon.WhyView{
			IP: "203.0.113.9", Ban: &bySSH, Country: "XX", Blocklists: []string{"https://example.com/a", "https://example.com/b"},
		}, `203.0.113.9 is blocked:
  banned by ssh since 2026-12-12 09:14:13 until 2026-12-13 09:14:13 (step 2)
  in blocked country XX
  on blocklist https://example.com/a
  on blocklist https://example.com/b
`},
		{"exempt", daemon.WhyView{IP: "10.1.2.3", Exempt: "reserved"}, "10.1.2.3 is not blocked, it is private or reserved\n"},
		{"exempt with reasons", daemon.WhyView{
			IP: "198.51.100.10", Exempt: "allowlist", Ban: &daemon.BanView{IP: "198.51.100.10", Rule: "manual", Since: since},
		}, `198.51.100.10 is not blocked, it is allowlisted. That overrides:
  banned by manual since 2026-12-12 09:14:13, permanent
`},
		{"dry-run", daemon.WhyView{IP: "2001:db8:1:2::9", Ban: &bySSH64, DryRun: true}, `2001:db8:1:2::9 would be blocked, but denyd is in dry-run:
  banned with 2001:db8:1:2::/64 by ssh since 2026-12-12 09:14:13 until 2026-12-13 09:14:13 (step 2)
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := whyText(tt.why); got != tt.want {
				t.Errorf("got:\n%swant:\n%s", got, tt.want)
			}
		})
	}
}
