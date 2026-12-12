package daemon_test

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/daemon"
)

// serveControl serves d's control socket until the test ends. It returns the
// socket's path and a function that sends a request there.
func serveControl(t *testing.T, d *daemon.Daemon) (string, func(daemon.Request) daemon.Response) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.sock")
	go func() {
		if err := d.ServeControl(t.Context(), path); err != nil {
			t.Error(err)
		}
	}()
	// The first call may come before the daemon is listening.
	return path, func(req daemon.Request) daemon.Response {
		t.Helper()
		var err error
		for range 100 {
			var resp daemon.Response
			if resp, err = daemon.Call(path, req); err == nil {
				return resp
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no answer on %s: %v", path, err)
		return daemon.Response{}
	}
}

func TestControlSocket(t *testing.T) {
	d, _ := refreshed(t, false)
	path, call := serveControl(t, d)

	if resp := call(daemon.Request{Cmd: "ban", IP: "198.51.100.11", For: "1d"}); !resp.OK {
		t.Fatalf("ban = %+v, want OK", resp)
	}
	if err := d.ServeControl(t.Context(), path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("a second ServeControl on the socket = %v, want an in-use error", err)
	}
	second := newDaemon(t, true, func(script string) error {
		t.Errorf("a second run touched the running daemon's nft table: %q", script)
		return nil
	}, nil)
	if err := second.Run(t.Context(), path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("a second dry-run Run on the socket = %v, want an in-use error", err)
	}
	resp := call(daemon.Request{Cmd: "bans"})
	if len(resp.Bans) != 1 || resp.Bans[0].IP != "198.51.100.11" || resp.Bans[0].Rule != "manual" {
		t.Errorf("bans = %+v, want the manual ban on 198.51.100.11", resp)
	}

	if resp := call(daemon.Request{Cmd: "ban", IP: "127.0.0.1"}); resp.OK || !strings.Contains(resp.Error, "reserved") {
		t.Errorf("ban of 127.0.0.1 = %+v, want a refusal naming reserved", resp)
	}

	if resp := call(daemon.Request{Cmd: "ban", IP: "198.51.100.12", For: "0"}); resp.OK {
		t.Errorf("ban for 0 = %+v, want a refusal rather than a permanent ban", resp)
	}

	if resp := call(daemon.Request{Cmd: "unban", IP: "198.51.100.11"}); !resp.OK {
		t.Fatalf("unban = %+v, want OK", resp)
	}
	if resp := call(daemon.Request{Cmd: "bans"}); len(resp.Bans) != 0 {
		t.Errorf("bans after unban = %+v, want none", resp)
	}

	// bans lists an IPv6 ban as its /64, and unban takes that back.
	call(daemon.Request{Cmd: "ban", IP: "2001:db8:1:2::5"})
	listed := call(daemon.Request{Cmd: "bans"}).Bans
	if len(listed) != 1 || !strings.HasSuffix(listed[0].IP, "/64") {
		t.Fatalf("bans after an IPv6 ban = %+v, want one /64", listed)
	}
	if resp := call(daemon.Request{Cmd: "unban", IP: listed[0].IP}); !resp.OK {
		t.Errorf("unban %s = %+v, want OK", listed[0].IP, resp)
	}
	if resp := call(daemon.Request{Cmd: "ban", IP: "198.51.100.0/24"}); resp.OK || !strings.Contains(resp.Error, "give an address or an IPv6 /64") {
		t.Errorf("ban of an IPv4 prefix = %+v, want a refusal", resp)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestWhy(t *testing.T) {
	var logs bytes.Buffer
	d, _ := refreshedIn(t, t.TempDir(), false, slog.New(slog.NewTextHandler(&logs, nil)))
	_, call := serveControl(t, d)
	bannedBySSH(d, "198.51.100.9")
	bannedBySSH(d, "2001:db8:1:2::5")
	if resp := call(daemon.Request{Cmd: "ban", IP: "203.0.113.70"}); !resp.OK {
		t.Fatalf("ban = %+v, want OK", resp)
	}

	tests := []struct {
		name, ip   string
		exempt     string
		banned     string // the banned range
		rule       string
		country    string
		blocklists []string
	}{
		{name: "nothing blocks it", ip: "198.51.100.11"},
		{name: "banned", ip: "198.51.100.9", banned: "198.51.100.9", rule: "ssh"},
		{name: "banned, as an IPv4-mapped address", ip: "::ffff:198.51.100.9", banned: "198.51.100.9", rule: "ssh"},
		{name: "banned with a neighbour in its /64", ip: "2001:db8:1:2::9", banned: "2001:db8:1:2::/64", rule: "ssh"},
		{name: "in a blocked country", ip: "203.0.113.9", country: "XX"},
		{name: "on one of the blocklists", ip: "192.0.2.5", blocklists: []string{"block"}},
		{name: "every reason at once", ip: "203.0.113.70", banned: "203.0.113.70", rule: "manual", country: "XX", blocklists: []string{"block", "block2"}},
		{name: "allowlisted", ip: "198.51.100.10", exempt: "allowlist"},
		{name: "never-block", ip: "192.0.2.200", exempt: "never-block"},
		{name: "reserved", ip: "10.1.2.3", exempt: "reserved"},
		{name: "the server's own, in a blocked country", ip: "203.0.113.20", exempt: "own", country: "XX"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := call(daemon.Request{Cmd: "why", IP: tt.ip})
			if !resp.OK {
				t.Fatalf("why %s = %+v, want OK", tt.ip, resp)
			}
			got := resp.Why
			var b daemon.BanView
			if got.Ban != nil {
				b = *got.Ban
			}
			var blocklists []string
			for _, url := range got.Blocklists {
				blocklists = append(blocklists, filepath.Base(url))
			}
			if got.Exempt != tt.exempt || b.IP != tt.banned || b.Rule != tt.rule || got.Country != tt.country || !slices.Equal(blocklists, tt.blocklists) || got.DryRun {
				t.Errorf("why %s = %+v with ban %+v, want %+v", tt.ip, got, b, tt)
			}
			if tt.rule == "ssh" && (b.Step != 1 || b.Expires.Sub(b.Since) != time.Hour) {
				t.Errorf("why %s gave the ban %+v, want step 1 for an hour", tt.ip, b)
			}
		})
	}
	if strings.Contains(logs.String(), "Problem:") {
		t.Errorf("a lookup opened a problem: %s", logs.String())
	}

	if resp := call(daemon.Request{Cmd: "why", IP: "198.51.100.0/24"}); resp.OK || !strings.Contains(resp.Error, "give an IPv4 or IPv6 address") {
		t.Errorf("why of a prefix = %+v, want a refusal", resp)
	}
}

func TestWhyInDryRun(t *testing.T) {
	d, _ := refreshed(t, true)
	_, call := serveControl(t, d)
	resp := call(daemon.Request{Cmd: "why", IP: "203.0.113.9"})
	if !resp.OK || !resp.Why.DryRun || resp.Why.Country != "XX" {
		t.Errorf("why in dry-run = %+v, want blocked country XX marked as dry-run", resp)
	}
}

func TestControlSocketLeavesOtherFilesAlone(t *testing.T) {
	d, _ := refreshed(t, false)
	file := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := d.ServeControl(t.Context(), file); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("ServeControl on a regular file = %v, want a not-a-socket error", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("ServeControl removed the file: %v", err)
	}
}

// A Unix socket peer has no host:port address, and /check trusts the
// X-Denyd-IP header from such a peer.
func TestCheckOverUnixSocket(t *testing.T) {
	d, _ := refreshed(t, false)
	ip := netip.MustParseAddr("198.51.100.11")
	if _, err := d.BanIP(ip, time.Hour, now); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "h.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: d.Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		},
	}}
	req, err := http.NewRequestWithContext(t.Context(), "GET", "http://denyd/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Denyd-IP", ip.String())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /check for a banned address over a Unix socket = %d, want 403", resp.StatusCode)
	}
}
