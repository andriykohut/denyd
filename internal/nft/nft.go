// Package nft builds the nftables scripts that enforce denyd's bans and lists,
// and runs them with the nft command. Everything lives in denyd's own table,
// inet denyd, so the rest of the firewall is never touched.
package nft

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/netlist"
)

// The chain hooks at priority raw (-300), ahead of connection tracking and of
// Docker's destination rewriting (-100).
const table = `table inet denyd {
	set allow4 { type ipv4_addr; flags interval; }
	set allow6 { type ipv6_addr; flags interval; }
	set block4 { type ipv4_addr; flags interval; }
	set block6 { type ipv6_addr; flags interval; }
	set bans4 { type ipv4_addr; flags timeout; }
	set bans6 { type ipv6_addr; flags timeout; }	# /64 network addresses

	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		ip saddr @allow4 return
		ip6 saddr @allow6 return
		ip saddr @bans4 drop
		ip6 saddr and ffff:ffff:ffff:ffff:: @bans6 drop
		ip saddr @block4 drop
		ip6 saddr @block6 drop
	}
}
`

// Setup returns the script that creates the table if it is missing and
// rewrites its rules. It is safe to run repeatedly: set elements survive.
func Setup() string {
	return "add table inet denyd\nflush table inet denyd\n\n" + table
}

// DeleteTable returns the script that removes the table with every ban and set
// in it. nft fails it when the table does not exist.
func DeleteTable() string {
	return "delete table inet denyd\n"
}

// AddBans returns the script that bans each of bans until its expiry, with the
// timeout rounded up to whole seconds. A ban with no expiry is permanent and
// one that has expired at now is skipped. The script is empty when nothing is
// left to add, which nft would reject.
func AddBans(bans []ban.Ban, now time.Time) string {
	var script strings.Builder
	for _, b := range bans {
		timeout := ""
		if !b.Expires.IsZero() {
			remaining := b.Expires.Sub(now)
			if remaining <= 0 {
				continue
			}
			timeout = fmt.Sprintf(" timeout %ds", int(math.Ceil(remaining.Seconds())))
		}
		fmt.Fprintf(&script, "add element inet denyd %s { %s%s }\n", banSet(b), b.Key.Addr(), timeout)
	}
	return script.String()
}

func DeleteBan(b ban.Ban) string {
	return fmt.Sprintf("delete element inet denyd %s { %s }\n", banSet(b), b.Key.Addr())
}

func banSet(b ban.Ban) string {
	if b.Key.Addr().Is4() {
		return "bans4"
	}
	return "bans6"
}

// ReplaceSet returns the script that replaces the contents of the IPv4 and
// IPv6 sets of name, which is "allow" or "block", with rs merged into
// non-overlapping ranges. An empty rs empties the sets.
func ReplaceSet(name string, rs []netlist.Range) string {
	var v4, v6 []string
	for _, r := range netlist.Merge(rs) {
		if r.From.Is4() {
			v4 = append(v4, rangeElement(r))
		} else {
			v6 = append(v6, rangeElement(r))
		}
	}
	return replaceElements(name+"4", v4) + replaceElements(name+"6", v6)
}

func replaceElements(set string, elements []string) string {
	script := "flush set inet denyd " + set + "\n"
	if len(elements) > 0 {
		script += "add element inet denyd " + set + " { " + strings.Join(elements, ", ") + " }\n"
	}
	return script
}

func rangeElement(r netlist.Range) string {
	if r.From == r.To {
		return r.From.String()
	}
	return r.From.String() + "-" + r.To.String()
}

// runTimeout leaves room for a push of every country range, which takes seconds.
const runTimeout = time.Minute

// Run applies script to nftables in one transaction, so either all of it takes
// effect or none. A delete of an element that is already gone is not an error,
// and nft is killed if it has not finished within a minute.
func Run(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("nft: timed out after %s", runTimeout)
		}
		alreadyGone := strings.HasPrefix(script, "delete element") && strings.Contains(stderr.String(), "No such file or directory")
		if alreadyGone {
			return nil
		}
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func Available() error {
	return exec.Command("nft", "--version").Run()
}
