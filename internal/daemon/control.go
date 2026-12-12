package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

const (
	controlTimeout = 10 * time.Second
	controlMode    = 0o600
)

// Request is a command for the control socket. Cmd is "ban", "unban" or "bans".
// IP is an address, or an IPv6 /64 as "bans" lists it. For is the ban length in
// the config's duration syntax ("1d"), empty for a permanent ban.
type Request struct {
	Cmd string `json:"cmd"`
	IP  string `json:"ip"`
	For string `json:"for"`
}

// Response answers a Request. A refused command has OK false and says why in
// Error. Bans lists the bans in force for "bans" and holds the new ban for "ban".
type Response struct {
	OK    bool      `json:"ok"`
	Error string    `json:"error"`
	Bans  []BanView `json:"bans"`
}

// ServeControl serves the control socket at path until ctx is done. It replaces
// a stale socket file and lets only its owner connect. Each connection carries
// one JSON Request and gets one JSON Response.
func (d *Daemon) ServeControl(ctx context.Context, path string) error {
	ln, err := listenUnix(path, controlMode)
	if err != nil {
		return err
	}
	return d.serveControl(ctx, ln)
}

func (d *Daemon) serveControl(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go d.handleControl(conn)
	}
}

func (d *Daemon) handleControl(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(controlTimeout))
	var req Request
	err := json.NewDecoder(conn).Decode(&req)
	var bans []BanView
	if err == nil {
		bans, err = d.control(req, time.Now())
	}
	resp := Response{OK: err == nil, Bans: bans}
	if err != nil {
		resp.Error = err.Error()
	}
	json.NewEncoder(conn).Encode(resp)
}

func (d *Daemon) control(req Request, now time.Time) ([]BanView, error) {
	switch req.Cmd {
	case "bans":
		return d.Bans(now), nil
	case "ban", "unban":
		return d.changeBan(req, now)
	}
	return nil, fmt.Errorf("unknown command %q", req.Cmd)
}

func (d *Daemon) changeBan(req Request, now time.Time) ([]BanView, error) {
	ip, err := parseTarget(req.IP)
	if err != nil {
		return nil, err
	}
	if req.Cmd == "unban" {
		_, err = d.UnbanIP(ip, now)
		return nil, err
	}
	var length config.Duration
	if req.For != "" {
		if err := length.UnmarshalText([]byte(req.For)); err != nil {
			return nil, err
		}
	}
	b, err := d.BanIP(ip, time.Duration(length), now)
	if err != nil {
		return nil, err
	}
	return []BanView{b}, nil
}

// parseTarget reads an address, or an IPv6 /64 prefix as "bans" lists it, which
// it replaces by its network address: the same ban key.
func parseTarget(s string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() && p.Bits() == 64 {
		return p.Masked().Addr(), nil
	}
	return netip.Addr{}, fmt.Errorf("%s: give an address or an IPv6 /64", s)
}

// Call sends req to the control socket at path and returns the daemon's
// response. A response with OK false is not an error here.
func Call(path string, req Request) (Response, error) {
	conn, err := net.DialTimeout("unix", path, controlTimeout)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(controlTimeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.NewDecoder(conn).Decode(&resp)
	return resp, err
}
