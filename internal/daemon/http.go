package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

// Handler serves GET /check: 200 lets the visitor named by the X-Denyd-IP
// header through and 403 turns them away. The header is believed only when it
// comes from this machine; a missing, untrusted or invalid one is answered with
// 200, so a misconfigured proxy never locks everybody out.
//
// GET /bans lists the bans in force as JSON, and GET /metrics serves Prometheus
// metrics.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /check", d.check)
	mux.HandleFunc("GET /bans", d.serveBans)
	mux.HandleFunc("GET /metrics", d.serveMetrics)
	return mux
}

func (d *Daemon) check(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	v := d.checkRequest(r, start)
	d.metrics.check(checkResult(v), time.Since(start))
	if v.Allow {
		return
	}
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, "Access denied")
}

func checkResult(v Verdict) string {
	switch {
	case v.WouldDeny:
		return "would_deny"
	case !v.Allow:
		return "deny"
	default:
		return "allow"
	}
}

func (d *Daemon) serveBans(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.Bans(time.Now()))
}

func (d *Daemon) serveMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	d.metrics.write(w, len(d.engine.Active(time.Now())), d.snap.Load().lists)
}

func (d *Daemon) checkRequest(r *http.Request, now time.Time) Verdict {
	// A Unix socket peer has no host:port address, and is trusted like loopback.
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && !peer.Addr().Unmap().IsLoopback() {
		text := fmt.Sprintf("/check ignored X-Denyd-IP from %s, which is neither loopback nor a Unix socket", peer.Addr())
		d.openProblem(&d.requestProblems, "check-untrusted", text, now)
		return allow("no-ip")
	}
	ip, ok := visitorIP(r)
	if !ok {
		d.openProblem(&d.requestProblems, "check-no-ip", "/check got no usable X-Denyd-IP header from the proxy", now)
		return allow("no-ip")
	}
	return d.Decide(ip, now)
}

// visitorIP returns the address in X-Denyd-IP. A request with several values
// has none: a proxy that appends to the header instead of replacing it would
// otherwise pass on one the visitor chose.
func visitorIP(r *http.Request) (netip.Addr, bool) {
	values := r.Header.Values("X-Denyd-IP")
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(values[0])
	return ip, err == nil
}
