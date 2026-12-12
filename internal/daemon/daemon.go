// Package daemon ties denyd together: it keeps the country file, blocklists
// and allowlist fresh, pushes them to nftables, turns matched log lines into
// bans, and answers the reverse proxy's per-request check.
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/match"
	"github.com/andriykohut/denyd/internal/netlist"
	"github.com/andriykohut/denyd/internal/notify"
)

const (
	postTimeout = 30 * time.Second
	stateFile   = "state.json"
)

// Options configures New. Nft applies a script to nftables; in production it
// is nft.Run. A nil HTTPClient means a client with a one-minute timeout, a nil
// Logger discards everything, and a nil InterfaceAddrs means net.InterfaceAddrs.
type Options struct {
	Config         *config.Config
	StateDir       string
	Nft            func(script string) error
	HTTPClient     *http.Client
	Logger         *slog.Logger
	InterfaceAddrs func() ([]net.Addr, error)
}

type Daemon struct {
	cfg      *config.Config
	stateDir string
	nft      func(script string) error
	client   *http.Client
	log      *slog.Logger
	engine   *ban.Engine
	notifier *notify.Notifier // nil when no webhook is configured
	metrics  *metrics

	// rules are the log rules grouped by their source, "journald" or a path.
	rules map[string][]ruleMatcher

	// saveMu keeps an older state snapshot from being renamed over a newer one
	// when several log followers ban at once.
	saveMu sync.Mutex

	// pushMu serialises nft pushes to the bans set and guards bansPushFailed.
	// After a failed push the next one adds every active ban, because the
	// failed ones never reached nftables.
	pushMu         sync.Mutex
	bansPushFailed bool

	// lookup is a field so tests can replace DNS.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	interfaceAddrs func() ([]net.Addr, error)

	// problems are opened and closed by the code that hits them. Only
	// requestProblems are ever expired: expiring problems would close a
	// download problem between its hourly or daily retries.
	problems        notify.Problems
	requestProblems notify.Problems

	snap atomic.Pointer[snapshot]

	dbip source
	// countries is the lookup table of the country file in use, countriesFile
	// that file's path, and blockedCountries its ranges in the blocked countries.
	countries        *netlist.Table
	countriesFile    string
	blockedCountries []netlist.Range

	blocklists []*source
	neverBlock []*source
	hosts      []*source
	own        []netlist.Range // the server's own addresses, without reserved ones

	// A side whose last nft push failed is rebuilt and pushed again on the
	// next Refresh, whether or not any of its sources is due.
	blockPushFailed bool
	allowPushFailed bool
}

type ruleMatcher struct {
	rule    config.Rule
	matcher *match.Matcher
}

// New builds a Daemon. Outside dry-run it restores the bans and hit counts in
// <StateDir>/state.json; in dry-run it starts empty and never touches the file.
// It fails when a rule's regular expression does not compile.
func New(o Options) (*Daemon, error) {
	cfg := o.Config
	rules, err := ruleMatchers(cfg.Rules)
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		cfg:        cfg,
		stateDir:   o.StateDir,
		nft:        o.Nft,
		client:     o.HTTPClient,
		log:        o.Logger,
		metrics:    newMetrics(cfg.Rules),
		rules:      rules,
		lookup:     lookupHost,
		dbip:       source{name: "db-ip", every: dbipEvery},
		countries:  netlist.NewTable(nil),
		blocklists: listSources(cfg.Blocklists),
		neverBlock: listSources(cfg.NeverBlock),

		interfaceAddrs: o.InterfaceAddrs,
	}
	if d.client == nil {
		d.client = &http.Client{Timeout: time.Minute}
	}
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	if d.interfaceAddrs == nil {
		d.interfaceAddrs = net.InterfaceAddrs
	}
	for _, host := range cfg.Allow.Hostnames {
		d.hosts = append(d.hosts, &source{name: host, every: hostsEvery})
	}
	if cfg.Notify.URL != "" {
		d.notifier = notify.New(cfg.Notify.Body)
	}

	st := ban.State{Version: 1}
	if !cfg.DryRun {
		if st, err = ban.LoadState(filepath.Join(o.StateDir, stateFile)); err != nil {
			return nil, fmt.Errorf("load state: %w", err)
		}
	}
	d.engine = ban.NewEngine(ruleLimits(cfg.Rules), time.Duration(cfg.ForgetAfter), st, time.Now())
	d.snap.Store(&snapshot{})
	return d, nil
}

func ruleMatchers(rules []config.Rule) (map[string][]ruleMatcher, error) {
	bySource := map[string][]ruleMatcher{}
	for _, r := range rules {
		m, err := match.New(r)
		if err != nil {
			return nil, err
		}
		bySource[r.Source] = append(bySource[r.Source], ruleMatcher{rule: r, matcher: m})
	}
	return bySource, nil
}

func lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func ruleLimits(rules []config.Rule) map[string]ban.Limits {
	limits := make(map[string]ban.Limits, len(rules))
	for _, r := range rules {
		limits[r.Name] = ban.Limits{Hits: r.Hits, Within: time.Duration(r.Within), Ladder: r.Ban}
	}
	return limits
}

func (d *Daemon) openProblem(p *notify.Problems, key, text string, now time.Time) {
	if e, ok := p.Open(key, text, now); ok {
		d.report(e, now)
	}
}

func (d *Daemon) closeProblem(p *notify.Problems, key string, now time.Time) {
	if e, ok := p.Close(key); ok {
		d.report(e, now)
	}
}

// report logs e, at Warn for a "Problem:" event and at Info otherwise, and then
// sends it with notify.
func (d *Daemon) report(e notify.Event, now time.Time) {
	level := slog.LevelInfo
	if strings.HasPrefix(e.Text, "Problem:") {
		level = slog.LevelWarn
	}
	d.log.Log(context.Background(), level, e.Text)
	d.notify(e, now)
}

// notify posts e when a webhook is configured, unless the notifier holds it
// back to group with other events.
func (d *Daemon) notify(e notify.Event, now time.Time) {
	if d.notifier == nil {
		return
	}
	if body, ok := d.notifier.Add(e, now); ok {
		go d.post(body)
	}
}

func (d *Daemon) post(body string) {
	ctx, cancel := context.WithTimeout(context.Background(), postTimeout)
	defer cancel()
	if err := notify.Post(ctx, d.client, d.cfg.Notify.URL, d.cfg.Notify.Headers, body); err != nil {
		d.log.Warn("send notification", "err", err)
	}
}

// runNft applies script, which updates the nft set called name, except in
// dry-run. A failure opens the problem "nft:<name>", which the next success for
// the same name closes.
func (d *Daemon) runNft(name, script string, now time.Time) error {
	if d.cfg.DryRun {
		return nil
	}
	key := "nft:" + name
	if err := d.nft(script); err != nil {
		err = fmt.Errorf("nft %s set: %w", name, err)
		d.openProblem(&d.problems, key, err.Error(), now)
		return err
	}
	d.closeProblem(&d.problems, key, now)
	return nil
}
