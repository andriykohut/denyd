package main

import (
	"bufio"
	"cmp"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/match"
)

// maxLine leaves room for long journald JSON records.
const maxLine = 1 << 20

// testRule is `denyd test`. It reads the config without Load, so it needs no
// root ownership.
func testRule(args []string) error {
	flags := flag.NewFlagSet("test", flag.ExitOnError)
	configPath := flags.String("config", defaultConfig, "config `file`")
	positionals := parseWithArgs(flags, args, 2)
	name, path := positionals[0], positionals[1]

	data, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}
	in := os.Stdin
	if path != "-" {
		if in, err = os.Open(path); err != nil {
			return err
		}
		defer in.Close()
	}
	return runTest(cfg, name, in, os.Stdout)
}

// runTest prints each line of in that the named rule matches after the address
// it blames, then a blank line and the hits per banned range, most first. A
// range is marked when its hits reach the rule's threshold: within the rule's
// window when the rule can tell when each line was logged, and counting every
// hit otherwise, which a last line then says. The rule's source is ignored. It
// returns an error when the rule does not exist, matches no line, or a matched
// line's time cannot be read, so scripts can tell.
func runTest(cfg *config.Config, name string, in io.Reader, out io.Writer) error {
	i := slices.IndexFunc(cfg.Rules, func(r config.Rule) bool { return r.Name == name })
	if i < 0 {
		return fmt.Errorf("no rule %q", name)
	}
	rule := cfg.Rules[i]
	matcher := match.New(rule)
	timed := matcher.Timed()
	within := time.Duration(rule.Within)
	now := time.Now()

	hits := map[netip.Prefix]int{}
	times := map[netip.Prefix][]time.Time{}
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, maxLine)
	for n := 1; lines.Scan(); n++ {
		line := match.Parse(lines.Bytes())
		ip, ok := matcher.Match(line)
		if !ok {
			continue
		}
		key := ban.KeyOf(ip)
		hits[key]++
		if timed {
			t, err := matcher.Time(line, now)
			if err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
			times[key] = append(times[key], t)
		}
		fmt.Fprintf(out, "%s\t%s\n", ip, lines.Bytes())
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if len(hits) == 0 {
		return fmt.Errorf("no lines matched rule %q", name)
	}

	fmt.Fprintln(out)
	ranges := slices.SortedFunc(maps.Keys(hits), func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(hits[b], hits[a]), a.Compare(b))
	})
	for _, r := range ranges {
		count := fmt.Sprintf("%d hits", hits[r])
		if hits[r] == 1 {
			count = "1 hit"
		}
		fmt.Fprintf(out, "%s\t%s", ban.KeyText(r), count)
		switch {
		case timed && reaches(times[r], rule.Hits, within):
			fmt.Fprintf(out, "\treaches threshold (%d in %s)", rule.Hits, config.FormatDuration(within))
		case !timed && hits[r] >= rule.Hits:
			fmt.Fprintf(out, "\treaches threshold (%d)", rule.Hits)
		}
		fmt.Fprintln(out)
	}
	if !timed && rule.Hits > 1 {
		fmt.Fprintf(out, "\nwithin (%s) not applied: %s has no time\n", config.FormatDuration(within), rule.Name)
	}
	return nil
}

// reaches reports whether hits of times fall within within, the check the
// daemon makes as each hit arrives. It sorts times, since logs can hold lines
// slightly out of order.
func reaches(times []time.Time, hits int, within time.Duration) bool {
	slices.SortFunc(times, time.Time.Compare)
	for i := 0; i+hits <= len(times); i++ {
		if times[i+hits-1].Sub(times[i]) <= within {
			return true
		}
	}
	return false
}
