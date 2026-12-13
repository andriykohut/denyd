package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/netlist"
	"github.com/andriykohut/denyd/internal/nft"
)

const (
	dbipEvery             = 24 * time.Hour
	hostsEvery            = 5 * time.Minute
	lookupTimeout         = 10 * time.Second
	failuresBeforeProblem = 3
)

// Verdict is the answer to whether an address may connect. Reason is
// "allowlist", "own" for one of the server's own addresses, "never-block",
// "reserved", "banned", "country:<CC>", "blocklist", "ok", or "no-ip" when a
// request named no usable address. In dry-run a deny becomes an allow that
// keeps its Reason and sets WouldDeny.
type Verdict struct {
	Allow     bool
	Reason    string
	WouldDeny bool
}

func allow(reason string) Verdict { return Verdict{Allow: true, Reason: reason} }
func deny(reason string) Verdict  { return Verdict{Reason: reason} }

// source is something Refresh keeps up to date: a list, the country file or an
// allowlist hostname, named by its URL, "db-ip" or the hostname.
type source struct {
	name      string
	every     time.Duration
	attempted time.Time
	updated   time.Time // of the last attempt that succeeded
	failures  int
	ranges    []netlist.Range // nil for the country file, which Daemon.countries holds
}

func (s *source) due(now time.Time) bool {
	return s.attempted.IsZero() || now.Sub(s.attempted) >= s.every
}

func listSources(lists []config.List) []*source {
	sources := make([]*source, len(lists))
	for i, l := range lists {
		sources[i] = &source{name: l.URL, every: time.Duration(l.Every)}
	}
	return sources
}

type listTable struct {
	url   string
	table *netlist.Table
}

func rangesOf(sources []*source) []netlist.Range {
	var all []netlist.Range
	for _, s := range sources {
		all = append(all, s.ranges...)
	}
	return all
}

// snapshot holds the lookup tables Decide reads. It is replaced as a whole and
// never modified; a nil table matches nothing.
type snapshot struct {
	countries  *netlist.Table
	blocklists []listTable
	neverBlock *netlist.Table
	allow      *netlist.Table
	own        *netlist.Table
	lists      map[string]listStat
}

func tableLookup(t *netlist.Table, ip netip.Addr) (string, bool) {
	if t == nil {
		return "", false
	}
	return t.Lookup(ip)
}

// Refresh makes one pass over every source that is due at now: the country
// file daily, each list on its own interval and allowlist hostnames every five
// minutes, or on every pass until they first resolve. Every pass also reads the
// server's own addresses. It then rebuilds the lookup tables and nftables sets
// of each side (block: country file and blocklists; allow: addresses, hostnames,
// never-block lists and the server's own addresses) that had a download
// attempted, a hostname resolved or an own address changed, or whose last nft
// push failed, and of both on the first pass. It also pushes the active bans
// again when the last push of a ban failed.
//
// A source that fails keeps its previous ranges, and a failure never stops the
// rest of the pass. Refresh returns all failures joined, except hostnames that
// fail to resolve, which are only logged. It must not run concurrently with
// itself.
func (d *Daemon) Refresh(ctx context.Context, now time.Time) error {
	countriesTried, countriesErr := d.refreshCountries(ctx, now)
	blocklistsTried, blocklistsErr := d.refreshLists(ctx, now, d.blocklists)
	neverBlockTried, neverBlockErr := d.refreshLists(ctx, now, d.neverBlock)
	hostsResolved := d.resolveHosts(ctx, now)
	ownChanged, ownErr := d.refreshOwn()
	errs := []error{countriesErr, blocklistsErr, neverBlockErr, ownErr}

	next := *d.snap.Load()
	if countriesTried || blocklistsTried || d.blockPushFailed || next.countries == nil {
		errs = append(errs, d.rebuildBlock(&next, now))
	}
	if neverBlockTried || hostsResolved || ownChanged || d.allowPushFailed || next.allow == nil {
		errs = append(errs, d.rebuildAllow(&next, now))
	}
	errs = append(errs, d.pushBans(nil, now))
	next.lists = d.listStats()
	d.snap.Store(&next)
	return errors.Join(errs...)
}

// refreshCountries loads this month's country file, downloading it when it is
// missing, and then deletes the files of earlier months. A file with fewer than
// half the ranges of the one in use is a failure and is deleted, so that the
// next pass downloads it again. Until a file has loaded, a failure falls back to
// the newest file of an earlier month. A file already loaded is not read again.
func (d *Daemon) refreshCountries(ctx context.Context, now time.Time) (bool, error) {
	if !d.dbip.due(now) {
		return false, nil
	}
	current := filepath.Join(d.stateDir, "dbip-country-lite-"+now.UTC().Format("2006-01")+".csv.gz")
	if current == d.countriesFile {
		return false, d.record(&d.dbip, nil, now)
	}
	older := d.olderCountryFiles(current)
	// An interval of 0 downloads only when this month's file is missing.
	ranges, err := netlist.Refresh(ctx, d.client, netlist.DBIPURL(now), current, 0, netlist.ParseDBIP)
	if loaded := d.countries.Len(); err == nil && 2*len(ranges) < loaded {
		err = errors.Join(fmt.Errorf("%s has %d ranges, the file in use has %d", filepath.Base(current), len(ranges), loaded), os.Remove(current))
	}
	if err == nil {
		d.loadCountries(ranges, current)
		return true, errors.Join(d.record(&d.dbip, nil, now), removeFiles(older))
	}
	err = fmt.Errorf("db-ip: %w", err)
	if d.countries.Len() == 0 && len(older) > 0 {
		newest := older[len(older)-1]
		fallback, fallbackErr := netlist.Refresh(ctx, d.client, "", newest, 0, netlist.ParseDBIP)
		if fallbackErr != nil {
			err = errors.Join(err, fmt.Errorf("db-ip %s: %w", filepath.Base(newest), fallbackErr))
		}
		if len(fallback) > 0 {
			d.loadCountries(fallback, newest)
		}
	}
	return true, d.record(&d.dbip, err, now)
}

// loadCountries keeps the lookup table of rows, read from file, and the rows of
// the blocked countries, without reserved space. The rows themselves are not kept: they take
// several times the memory of the table.
func (d *Daemon) loadCountries(rows []netlist.Range, file string) {
	var blocked []netlist.Range
	for _, r := range rows {
		if slices.Contains(d.cfg.Countries.Block, r.Label) {
			blocked = append(blocked, r)
		}
	}
	d.countries = netlist.NewTable(rows)
	d.countriesFile = file
	d.blockedCountries = netlist.StripReserved(blocked)
}

func removeFiles(files []string) error {
	var errs []error
	for _, file := range files {
		errs = append(errs, os.Remove(file))
	}
	return errors.Join(errs...)
}

// olderCountryFiles returns the country files of earlier months, oldest first.
func (d *Daemon) olderCountryFiles(current string) []string {
	files, _ := filepath.Glob(filepath.Join(d.stateDir, "dbip-country-lite-*.csv.gz"))
	slices.Sort(files)
	return slices.DeleteFunc(files, func(file string) bool { return file >= current })
}

func (d *Daemon) refreshLists(ctx context.Context, now time.Time, lists []*source) (bool, error) {
	var tried bool
	var errs []error
	for _, s := range lists {
		if !s.due(now) {
			continue
		}
		tried = true
		sum := sha256.Sum256([]byte(s.name))
		path := filepath.Join(d.stateDir, "lists", fmt.Sprintf("%x.txt", sum[:8]))
		// After the first pass the schedule alone decides. The stored copy is
		// always a little younger than the attempt that wrote it, so judging by
		// its age would skip every other due download.
		maxAge := s.every
		if !s.attempted.IsZero() {
			maxAge = time.Nanosecond
		}
		ranges, err := netlist.Refresh(ctx, d.client, s.name, path, maxAge, netlist.ParseList)
		// A failure that loaded nothing keeps the previous ranges.
		if err == nil || len(ranges) > 0 {
			s.ranges = ranges
		}
		errs = append(errs, d.record(s, err, now))
	}
	return tried, errors.Join(errs...)
}

// record stores the outcome of an attempt on s. The third failure in a row
// opens the problem "download:<name>" and the next success closes it.
func (d *Daemon) record(s *source, err error, now time.Time) error {
	s.attempted = now
	key := "download:" + s.name
	if err == nil {
		s.failures = 0
		s.updated = now
		d.closeProblem(&d.problems, key, now)
		return nil
	}
	s.failures++
	if s.failures >= failuresBeforeProblem {
		d.openProblem(&d.problems, key, err.Error(), now)
	}
	return err
}

// resolveHosts looks up the allowlist hostnames that are due, and on every pass
// those that have never resolved, whose failures are logged only when due. It
// reports whether any hostname resolved.
func (d *Daemon) resolveHosts(ctx context.Context, now time.Time) bool {
	var resolved bool
	for _, s := range d.hosts {
		due := s.due(now)
		if !due && !s.updated.IsZero() {
			continue
		}
		if due {
			s.attempted = now
		}
		addrs, err := d.resolve(ctx, s.name)
		if err != nil {
			if due {
				d.log.Warn("resolve allowlist hostname, keeping its previous addresses", "host", s.name, "err", err)
			}
			continue
		}
		s.ranges, s.updated = addrs, now
		resolved = true
	}
	return resolved
}

func (d *Daemon) resolve(ctx context.Context, host string) ([]netlist.Range, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, err := d.lookup(ctx, host)
	ranges := make([]netlist.Range, len(addrs))
	for i, addr := range addrs {
		addr = addr.Unmap().WithZone("")
		ranges[i] = netlist.Range{From: addr, To: addr}
	}
	return ranges, err
}

// refreshOwn reads the addresses of the server's network interfaces and reports
// whether they changed. Reserved ones are left out, since nothing blocks them.
func (d *Daemon) refreshOwn() (bool, error) {
	addrs, err := d.interfaceAddrs()
	if err != nil {
		return false, fmt.Errorf("read interface addresses: %w", err)
	}
	var own []netlist.Range
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil || netlist.IsReserved(prefix.Addr()) {
			continue
		}
		own = append(own, netlist.Range{From: prefix.Addr(), To: prefix.Addr()})
	}
	changed := !slices.Equal(own, d.own)
	d.own = own
	return changed, nil
}

func (d *Daemon) rebuildBlock(next *snapshot, now time.Time) error {
	blocked := slices.Clone(d.blockedCountries)
	next.countries = d.countries
	next.blocklists = make([]listTable, len(d.blocklists))
	for i, s := range d.blocklists {
		ranges := netlist.StripReserved(netlist.Merge(s.ranges))
		next.blocklists[i] = listTable{url: s.name, table: netlist.NewTable(ranges)}
		blocked = append(blocked, ranges...)
	}
	err := d.replaceSet("block", blocked, now)
	d.blockPushFailed = err != nil
	return err
}

func (d *Daemon) replaceSet(name string, rs []netlist.Range, now time.Time) error {
	return d.runNft(name, nft.ReplaceSet(name, rs), now)
}

func (d *Daemon) rebuildAllow(next *snapshot, now time.Time) error {
	var allowed []netlist.Range
	for _, p := range d.cfg.AllowPrefixes {
		allowed = append(allowed, netlist.PrefixRange(p))
	}
	allowed = append(allowed, rangesOf(d.hosts)...)
	neverBlock := netlist.Merge(rangesOf(d.neverBlock))
	next.allow = netlist.NewTable(netlist.Merge(allowed))
	next.neverBlock = netlist.NewTable(neverBlock)
	next.own = netlist.NewTable(netlist.Merge(d.own))
	err := d.replaceSet("allow", slices.Concat(allowed, neverBlock, d.own), now)
	d.allowPushFailed = err != nil
	return err
}

// Decide says whether ip may connect.
func (d *Daemon) Decide(ip netip.Addr, now time.Time) Verdict {
	v := d.verdict(ip.Unmap(), now)
	if !v.Allow && d.cfg.DryRun {
		v.Allow, v.WouldDeny = true, true
	}
	return v
}

// exemption returns "allowlist", "own", "never-block" or "reserved" when ip
// must never be blocked or banned, and "" otherwise.
func (s *snapshot) exemption(ip netip.Addr) string {
	if _, ok := tableLookup(s.allow, ip); ok {
		return "allowlist"
	}
	if _, ok := tableLookup(s.own, ip); ok {
		return "own"
	}
	if _, ok := tableLookup(s.neverBlock, ip); ok {
		return "never-block"
	}
	if netlist.IsReserved(ip) {
		return "reserved"
	}
	return ""
}

func (d *Daemon) verdict(ip netip.Addr, now time.Time) Verdict {
	s := d.snap.Load()
	if reason := s.exemption(ip); reason != "" {
		if reason == "never-block" {
			text := fmt.Sprintf("/check saw CDN address %s: the proxy is not passing the visitor's real IP (check its trusted proxies)", ip)
			d.openProblem(&d.requestProblems, "cdn-visitor", text, now)
		}
		return allow(reason)
	}
	if _, banned := d.engine.Banned(ip, now); banned {
		return deny("banned")
	}
	if reason := d.listed(s, ip); reason != "" {
		return deny(reason)
	}
	return allow("ok")
}

// listed returns "country:<CC>" when ip is in a blocked country, "blocklist"
// when a blocklist holds it, and "" otherwise.
func (d *Daemon) listed(s *snapshot, ip netip.Addr) string {
	if country := d.blockedCountry(s, ip); country != "" {
		return "country:" + country
	}
	if len(s.blocklistsWith(ip)) > 0 {
		return "blocklist"
	}
	return ""
}

// blockedCountry returns the country of ip when that country is blocked, and ""
// otherwise.
func (d *Daemon) blockedCountry(s *snapshot, ip netip.Addr) string {
	if country, ok := tableLookup(s.countries, ip); ok && slices.Contains(d.cfg.Countries.Block, country) {
		return country
	}
	return ""
}

// blocklistsWith returns the URLs of the blocklists that hold ip.
func (s *snapshot) blocklistsWith(ip netip.Addr) []string {
	var urls []string
	for _, l := range s.blocklists {
		if _, ok := l.table.Lookup(ip); ok {
			urls = append(urls, l.url)
		}
	}
	return urls
}

// WhyView is everything that decides whether denyd lets IP through. Any of Ban,
// Country and Blocklists blocks it, unless Exempt is set, which overrides them
// all, or DryRun, in which nothing is enforced.
type WhyView struct {
	IP string `json:"ip"`
	// Exempt is "allowlist", "own" for one of the server's own addresses,
	// "never-block", "reserved", or "" when IP is not exempt.
	Exempt string `json:"exempt"`
	// Ban is nil when there is none. An IPv6 ban covers a /64, so another
	// address may have caused it.
	Ban        *BanView `json:"ban"`
	Country    string   `json:"country"`    // only when it is blocked
	Blocklists []string `json:"blocklists"` // the URLs of those that hold IP
	DryRun     bool     `json:"dry_run"`
}

// Why looks up everything that decides whether ip may connect. Unlike Decide it
// changes nothing and reports no problem.
func (d *Daemon) Why(ip netip.Addr, now time.Time) WhyView {
	ip = ip.Unmap().WithZone("")
	s := d.snap.Load()
	w := WhyView{
		IP:         ip.String(),
		Exempt:     s.exemption(ip),
		Country:    d.blockedCountry(s, ip),
		Blocklists: s.blocklistsWith(ip),
		DryRun:     d.cfg.DryRun,
	}
	if b, ok := d.engine.Banned(ip, now); ok {
		v := d.view(b)
		w.Ban = &v
	}
	return w
}
