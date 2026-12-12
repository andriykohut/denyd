package daemon

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andriykohut/denyd/internal/config"
)

// checkBounds are the upper bounds, in seconds, of the
// denyd_check_duration_seconds buckets.
var checkBounds = [...]float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func label(name, value string) string { return name + `="` + labelEscaper.Replace(value) + `"` }

// counters counts events by their rendered label set, such as `rule="ssh"`.
type counters map[string]int

func (c counters) write(b *strings.Builder, name, help string) {
	writeHeader(b, name, help, "counter")
	for _, labels := range slices.Sorted(maps.Keys(c)) {
		fmt.Fprintf(b, "%s{%s} %d\n", name, labels, c[labels])
	}
}

func writeHeader(b *strings.Builder, name, help, kind string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

// listStat is what /metrics reports about one list.
type listStat struct {
	updated int64 // Unix time of the last successful refresh, 0 if there was none
	entries int
}

// listStats keys the lists by their /metrics label: "countries" for the DB-IP
// file, the URL for every other list.
func (d *Daemon) listStats() map[string]listStat {
	stats := map[string]listStat{"countries": statOf(&d.dbip, d.countries.Len())}
	for _, s := range slices.Concat(d.blocklists, d.neverBlock) {
		stats[s.name] = statOf(s, len(s.ranges))
	}
	return stats
}

func statOf(s *source, entries int) listStat {
	stat := listStat{entries: entries}
	if !s.updated.IsZero() {
		stat.updated = s.updated.Unix()
	}
	return stat
}

// metrics holds the counters and the /check latency histogram. It is safe for
// concurrent use.
type metrics struct {
	mu        sync.Mutex
	bans      counters
	ruleHits  counters
	linesRead counters
	checks    counters

	checkWithin  [len(checkBounds)]int // checks that took at most the matching bound
	checkCount   int
	checkSeconds float64
}

// newMetrics starts the counters of every rule and its source at 0, so that a
// rule that never matches and a log that is never read show up in /metrics.
func newMetrics(rules []config.Rule) *metrics {
	m := &metrics{bans: counters{}, ruleHits: counters{}, linesRead: counters{}, checks: counters{}}
	for _, r := range rules {
		m.ruleHits[label("rule", r.Name)] = 0
		m.linesRead[label("source", r.Source)] = 0
	}
	for _, result := range []string{"allow", "deny", "would_deny"} {
		m.checks[label("result", result)] = 0
	}
	return m
}

func (m *metrics) ruleHit(rule string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ruleHits[label("rule", rule)]++
}

func (m *metrics) lineRead(source string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.linesRead[label("source", source)]++
}

func (m *metrics) ban(rule, country string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bans[label("rule", rule)+","+label("country", country)]++
}

func (m *metrics) check(result string, took time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checks[label("result", result)]++
	seconds := took.Seconds()
	for i, bound := range checkBounds {
		if seconds <= bound {
			m.checkWithin[i]++
		}
	}
	m.checkCount++
	m.checkSeconds += seconds
}

// write renders every metric in the Prometheus text format, with the series
// sorted so that scrapes are stable. Gauges come from the caller, because they
// are read from the daemon at scrape time.
func (m *metrics) write(w io.Writer, activeBans int, lists map[string]listStat) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var b strings.Builder
	m.bans.write(&b, "denyd_bans_total", "Bans made from log lines.")
	m.ruleHits.write(&b, "denyd_rule_hits_total", "Log lines that matched a rule.")
	m.linesRead.write(&b, "denyd_lines_read_total", "Log lines read from a source.")
	writeHeader(&b, "denyd_active_bans", "Bans in force.", "gauge")
	fmt.Fprintf(&b, "denyd_active_bans %d\n", activeBans)
	m.checks.write(&b, "denyd_checks_total", "Answers given to /check.")
	m.writeCheckDuration(&b)
	writeListGauges(&b, lists)
	io.WriteString(w, b.String())
}

func (m *metrics) writeCheckDuration(b *strings.Builder) {
	const name = "denyd_check_duration_seconds"
	writeHeader(b, name, "Time taken to answer /check.", "histogram")
	for i, bound := range checkBounds {
		fmt.Fprintf(b, "%s_bucket{le=\"%g\"} %d\n", name, bound, m.checkWithin[i])
	}
	fmt.Fprintf(b, "%s_bucket{le=\"+Inf\"} %d\n", name, m.checkCount)
	fmt.Fprintf(b, "%s_sum %g\n", name, m.checkSeconds)
	fmt.Fprintf(b, "%s_count %d\n", name, m.checkCount)
}

func writeListGauges(b *strings.Builder, lists map[string]listStat) {
	names := slices.Sorted(maps.Keys(lists))
	writeHeader(b, "denyd_list_updated_timestamp_seconds", "Unix time of a list's last successful refresh.", "gauge")
	for _, name := range names {
		fmt.Fprintf(b, "denyd_list_updated_timestamp_seconds{%s} %d\n", label("list", name), lists[name].updated)
	}
	writeHeader(b, "denyd_list_entries", "Address ranges in a list.", "gauge")
	for _, name := range names {
		fmt.Fprintf(b, "denyd_list_entries{%s} %d\n", label("list", name), lists[name].entries)
	}
}
