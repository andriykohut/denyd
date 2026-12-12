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
// it blames, then a blank line and the hits per banned range, most first,
// marking the ranges that reach the rule's threshold. The rule's source and
// time window are ignored. It returns an error when the rule does not exist or
// matches no line, so scripts can tell.
func runTest(cfg *config.Config, name string, in io.Reader, out io.Writer) error {
	i := slices.IndexFunc(cfg.Rules, func(r config.Rule) bool { return r.Name == name })
	if i < 0 {
		return fmt.Errorf("no rule %q", name)
	}
	rule := cfg.Rules[i]
	matcher, err := match.New(rule)
	if err != nil {
		return err
	}

	hits := map[netip.Prefix]int{}
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, maxLine)
	for lines.Scan() {
		ip, ok := matcher.Match(match.Parse(lines.Bytes()))
		if !ok {
			continue
		}
		hits[ban.KeyOf(ip)]++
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
		fmt.Fprintf(out, "%s\t%s", rangeText(r), count)
		if hits[r] >= rule.Hits {
			fmt.Fprintf(out, "\treaches threshold (%d)", rule.Hits)
		}
		fmt.Fprintln(out)
	}
	return nil
}

// rangeText renders a ban key as `denyd bans` does: the address for IPv4, the
// /64 prefix for IPv6.
func rangeText(key netip.Prefix) string {
	if key.IsSingleIP() {
		return key.Addr().String()
	}
	return key.String()
}
