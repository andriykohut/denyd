package daemon

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/match"
	"github.com/andriykohut/denyd/internal/nft"
	"github.com/andriykohut/denyd/internal/notify"
)

// BanView is a ban as /bans and the control CLI show it. IP is the banned key:
// the address for IPv4, the /64 prefix for IPv6. Country is "" when the address
// is not in the country file, and Expires is omitted for a permanent ban.
type BanView struct {
	IP      string    `json:"ip"`
	Country string    `json:"country"`
	Rule    string    `json:"rule"`
	Since   time.Time `json:"since"`
	Expires time.Time `json:"expires,omitzero"`
	Step    int       `json:"step"`
}

// Observe feeds one record from source, "journald" or a log file path, to the
// rules that read it. A matched address that is allowlisted, the server's own,
// never-block or reserved is never banned, and one that a blocked country or a
// blocklist already keeps out does not count. A hit that reaches a rule's
// threshold bans the address in nftables and in the state file, and tells the
// webhook if the rule asks for it. In dry-run the ban is only logged, counted
// and listed by Bans, and the webhook hears nothing.
func (d *Daemon) Observe(source string, raw []byte, now time.Time) {
	d.metrics.lineRead(source)
	line := match.Parse(raw)
	for _, r := range d.rules[source] {
		ip, ok := r.matcher.Match(line)
		if !ok {
			continue
		}
		d.metrics.ruleHit(r.rule.Name)
		if d.guarded(r.rule.Name, ip, now) {
			continue
		}
		if b, banned := d.engine.Hit(r.rule.Name, ip, now); banned {
			d.applyBan(r.rule, b, now)
		}
	}
}

// guarded reports whether a hit from ip must not count: ip is exempt from bans,
// or a blocked country or a blocklist already keeps it out, so its lines record
// denyd's own refusals. Own, never-block and reserved addresses are logged: a
// rule matching one points to a misconfigured rule or proxy, or to a program on
// this server that trips the rule.
func (d *Daemon) guarded(rule string, ip netip.Addr, now time.Time) bool {
	s := d.snap.Load()
	reason := s.exemption(ip)
	switch reason {
	case "never-block":
		d.log.Warn("not banning a never-block address", "rule", rule, "ip", ip)
		text := fmt.Sprintf("rule %s matched CDN address %s: the log has the proxy's address, not the visitor's", rule, ip)
		d.openProblem(&d.requestProblems, "cdn-visitor", text, now)
	case "own":
		d.log.Warn("not banning the server's own address", "rule", rule, "ip", ip)
	case "reserved":
		d.log.Warn("not banning a reserved address", "rule", rule, "ip", ip)
	}
	return reason != "" || d.listed(s, ip) != ""
}

func (d *Daemon) applyBan(r config.Rule, b ban.Ban, now time.Time) {
	// A failed push is already a problem, and the next push or Refresh retries it.
	_ = d.pushBans([]ban.Ban{b}, now)
	d.saveState(now)

	v := d.view(b)
	duration := config.FormatDuration(b.Expires.Sub(b.Since))
	d.logAction("ban", "ip", v.IP, "country", v.Country, "rule", v.Rule, "step", v.Step, "duration", duration)
	d.metrics.ban(v.Rule, v.Country)
	if r.Notify && !d.cfg.DryRun {
		d.notify(banEvent(v, duration), now)
	}
}

// logAction logs a ban or unban at Info, as "would-ban" or "would-unban" in dry-run.
func (d *Daemon) logAction(action string, attrs ...any) {
	if d.cfg.DryRun {
		action = "would-" + action
	}
	d.log.Info(action, attrs...)
}

func banEvent(v BanView, duration string) notify.Event {
	who := v.IP
	if v.Country != "" {
		who += " (" + v.Country + ")"
	}
	return notify.Event{
		Text:     fmt.Sprintf("Banned %s by %s for %s", who, v.Rule, duration),
		IP:       v.IP,
		Country:  v.Country,
		Rule:     v.Rule,
		Duration: duration,
		Step:     v.Step,
	}
}

// BanIP bans the range of ip for dur, or forever when dur is 0, replacing any
// ban in force on it. It refuses a negative dur and allowlisted, own,
// never-block and reserved addresses. The ban is logged but never sent to the
// webhook. When nft fails the ban is still recorded, and the error is returned
// along with its view.
func (d *Daemon) BanIP(ip netip.Addr, dur time.Duration, now time.Time) (BanView, error) {
	ip = ip.Unmap()
	if dur < 0 {
		return BanView{}, fmt.Errorf("refusing to ban %s: negative duration %s", ip, dur)
	}
	if reason := d.snap.Load().exemption(ip); reason != "" {
		if reason == "allowlist" {
			reason = "allowlisted"
		}
		return BanView{}, fmt.Errorf("refusing to ban %s: %s address", ip, reason)
	}
	old, replacing := d.activeBan(ip, now)
	b := d.engine.Ban(ip, dur, now)
	v := d.view(b)
	duration := "permanent"
	if dur > 0 {
		duration = config.FormatDuration(dur)
	}
	d.logAction("ban", "ip", v.IP, "country", v.Country, "rule", v.Rule, "duration", duration)

	// Two scripts, because nft applies a script atomically and a delete of an
	// element that is already gone would take the add down with it.
	var errs []error
	if replacing {
		errs = append(errs, d.deleteBan(old, now))
	}
	errs = append(errs, d.pushBans([]ban.Ban{b}, now))
	d.saveState(now)
	return v, errors.Join(errs...)
}

func (d *Daemon) activeBan(ip netip.Addr, now time.Time) (ban.Ban, bool) {
	key := ban.KeyOf(ip)
	active := d.engine.Active(now)
	i := slices.IndexFunc(active, func(b ban.Ban) bool { return b.Key == key })
	if i < 0 {
		return ban.Ban{}, false
	}
	return active[i], true
}

// UnbanIP lifts the ban on the range of ip, logs that and returns the ban. It
// returns an error when there is none, and when nft fails to remove it, in
// which case the ban stays in force and recorded.
func (d *Daemon) UnbanIP(ip netip.Addr, now time.Time) (BanView, error) {
	ip = ip.Unmap()
	b, ok := d.activeBan(ip, now)
	if !ok {
		return BanView{}, fmt.Errorf("%s is not banned", ip)
	}
	if err := d.deleteBan(b, now); err != nil {
		return BanView{}, err
	}
	d.engine.Unban(ip)
	v := d.view(b)
	d.logAction("unban", "ip", v.IP, "rule", v.Rule)
	d.saveState(now)
	return v, nil
}

// pushBans adds added to the nft bans set, or every active ban while an earlier
// push is still failing, since the bans it lost are not in nftables. The
// nft:bans problem stays open until such a full push succeeds. A call with
// nothing to add, as from Refresh, does nothing unless a push is failing.
func (d *Daemon) pushBans(added []ban.Ban, now time.Time) error {
	d.pushMu.Lock()
	defer d.pushMu.Unlock()
	if d.bansPushFailed {
		added = d.engine.Active(now)
	}
	script := nft.AddBans(added, now)
	if script == "" {
		if d.bansPushFailed {
			d.bansPushFailed = false
			d.closeProblem(&d.problems, "nft:bans", now)
		}
		return nil
	}
	err := d.runNft("bans", script, now)
	d.bansPushFailed = err != nil
	return err
}

// deleteBan removes b from the nft bans set. While a push is failing it skips
// runNft, whose success would resolve the nft:bans problem too early.
func (d *Daemon) deleteBan(b ban.Ban, now time.Time) error {
	d.pushMu.Lock()
	defer d.pushMu.Unlock()
	if d.bansPushFailed {
		return d.nft(nft.DeleteBan(b))
	}
	return d.runNft("bans", nft.DeleteBan(b), now)
}

// Bans returns the bans in force at now, oldest first. In dry-run these are the
// bans that would have been made.
func (d *Daemon) Bans(now time.Time) []BanView {
	active := d.engine.Active(now)
	views := make([]BanView, len(active))
	for i, b := range active {
		views[i] = d.view(b)
	}
	return views
}

func (d *Daemon) view(b ban.Ban) BanView {
	country, _ := tableLookup(d.snap.Load().countries, b.Key.Addr())
	ip := b.Key.Addr().String()
	if !b.Key.IsSingleIP() {
		ip = b.Key.String()
	}
	return BanView{IP: ip, Country: country, Rule: b.Rule, Since: b.Since, Expires: b.Expires, Step: b.Step}
}

// saveState writes the bans, ban history and hit counts to the state file, except in
// dry-run. A failure opens the problem "state", which the next successful save
// closes; the bans stay in force until the daemon restarts.
func (d *Daemon) saveState(now time.Time) {
	if d.cfg.DryRun {
		return
	}
	d.saveMu.Lock()
	defer d.saveMu.Unlock()
	if err := ban.SaveState(filepath.Join(d.stateDir, stateFile), d.engine.State(now)); err != nil {
		d.openProblem(&d.problems, "state", fmt.Sprintf("save state: %v; bans and hit counts will not survive a restart", err), now)
		return
	}
	d.closeProblem(&d.problems, "state", now)
}
