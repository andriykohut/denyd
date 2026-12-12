package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

const (
	controlTimeout = 10 * time.Second
	controlMode    = 0o600
)

// Request is a command for the control socket. Cmd is "ban", "unban", "bans" or
// "why". IP is an address, or except for "why" an IPv6 /64 as "bans" lists it.
// For is a positive ban length in the config's duration syntax ("1d"), empty for
// a permanent ban.
type Request struct {
	Cmd string `json:"cmd"`
	IP  string `json:"ip"`
	For string `json:"for"`
}

// Response answers a Request. A refused command has OK false and says why in
// Error. Bans lists the bans in force for "bans" and holds the new ban for "ban".
// Why answers "why".
type Response struct {
	OK    bool      `json:"ok"`
	Error string    `json:"error"`
	Bans  []BanView `json:"bans"`
	Why   WhyView   `json:"why"`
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
	var handlers sync.WaitGroup
	defer handlers.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		handlers.Go(func() { d.handleControl(conn) })
	}
}

func (d *Daemon) handleControl(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(controlTimeout))
	var req Request
	err := json.NewDecoder(conn).Decode(&req)
	if errors.Is(err, io.EOF) {
		// Nobody to answer: another denyd checking whether this one runs sends nothing.
		return
	}
	var resp Response
	if err == nil {
		resp, err = d.control(req, time.Now())
	}
	resp.OK = err == nil
	if err != nil {
		resp.Error = err.Error()
	}
	if err := json.NewEncoder(conn).Encode(resp); err != nil {
		d.log.Warn("answer control request", "err", err)
	}
}

func (d *Daemon) control(req Request, now time.Time) (Response, error) {
	switch req.Cmd {
	case "bans":
		return Response{Bans: d.Bans(now)}, nil
	case "ban":
		bans, err := d.controlBan(req, now)
		return Response{Bans: bans}, err
	case "unban":
		bans, err := d.controlUnban(req, now)
		return Response{Bans: bans}, err
	case "why":
		ip, err := netip.ParseAddr(req.IP)
		if err != nil {
			return Response{}, fmt.Errorf("%s: give an IPv4 or IPv6 address", req.IP)
		}
		return Response{Why: d.Why(ip, now)}, nil
	}
	return Response{}, fmt.Errorf("unknown command %q", req.Cmd)
}

func (d *Daemon) controlBan(req Request, now time.Time) ([]BanView, error) {
	ip, err := parseTarget(req.IP)
	if err != nil {
		return nil, err
	}
	var length time.Duration
	if req.For != "" {
		if length, err = ParseBanLength(req.For); err != nil {
			return nil, err
		}
	}
	b, err := d.BanIP(ip, length, now)
	if err != nil {
		return nil, err
	}
	return []BanView{b}, nil
}

func (d *Daemon) controlUnban(req Request, now time.Time) ([]BanView, error) {
	ip, err := parseTarget(req.IP)
	if err != nil {
		return nil, err
	}
	_, err = d.UnbanIP(ip, now)
	return nil, err
}

// ParseBanLength reads a ban length in the config's duration syntax. Zero and
// negative lengths are errors, so a "0" cannot turn into a permanent ban.
func ParseBanLength(s string) (time.Duration, error) {
	var length config.Duration
	if err := length.UnmarshalText([]byte(s)); err != nil {
		return 0, err
	}
	if length <= 0 {
		return 0, errors.New("ban length must be positive")
	}
	return time.Duration(length), nil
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
