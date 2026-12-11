package daemon

import (
	"io"
	"net/http"
	"net/netip"
	"time"
)

// Handler serves GET /check: 200 lets the visitor named by the X-Denyd-IP
// header through and 403 turns them away. The header is believed only when it
// comes from this machine; a missing, untrusted or invalid one is answered with
// 200, so a misconfigured proxy never locks everybody out.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /check", d.check)
	return mux
}

func (d *Daemon) check(w http.ResponseWriter, r *http.Request) {
	if d.checkRequest(r, time.Now()).Allow {
		return
	}
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, "Access denied")
}

func (d *Daemon) checkRequest(r *http.Request, now time.Time) Verdict {
	ip, ok := visitorIP(r)
	if !ok {
		d.openProblem(&d.requestProblems, "check-no-ip", "/check got no usable X-Denyd-IP header from a trusted proxy", now)
		return allow("no-ip")
	}
	return d.Decide(ip, now)
}

// visitorIP returns the address in X-Denyd-IP if the request came from
// loopback or a Unix socket, whose peers have no host:port address. A request
// with several X-Denyd-IP values has none: a proxy that appends to the header
// instead of replacing it would otherwise pass on one the visitor chose.
func visitorIP(r *http.Request) (netip.Addr, bool) {
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && !peer.Addr().Unmap().IsLoopback() {
		return netip.Addr{}, false
	}
	values := r.Header.Values("X-Denyd-IP")
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(values[0])
	return ip, err == nil
}
