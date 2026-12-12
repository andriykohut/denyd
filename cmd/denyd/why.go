package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/andriykohut/denyd/internal/daemon"
)

// why is `denyd why`. Blocked or not, an answer is a success.
func why(args []string) error {
	ip := parseWithArgs(flag.NewFlagSet("why", flag.ExitOnError), args, 1)[0]
	resp, err := call(daemon.Request{Cmd: "why", IP: ip})
	if err != nil {
		return err
	}
	fmt.Print(whyText(resp.Why))
	if resp.Why.Country != "" {
		fmt.Fprintln(os.Stderr, dbipCredit)
	}
	return nil
}

var exemptions = map[string]string{
	"allowlist":   "allowlisted",
	"own":         "the server's own address",
	"never-block": "on a never-block list",
	"reserved":    "private or reserved",
}

// whyText renders w as a verdict line and, indented below it, one line for each
// reason to block the address.
func whyText(w daemon.WhyView) string {
	var reasons []string
	if w.Ban != nil {
		reasons = append(reasons, banText(w.IP, *w.Ban))
	}
	if w.Country != "" {
		reasons = append(reasons, "in blocked country "+w.Country)
	}
	for _, url := range w.Blocklists {
		reasons = append(reasons, "on blocklist "+url)
	}

	verdict := w.IP + " is not blocked"
	switch {
	case w.Exempt != "":
		verdict += ", it is " + exemptions[w.Exempt]
		if len(reasons) > 0 {
			verdict += ". That overrides:"
		}
	case len(reasons) > 0 && w.DryRun:
		verdict = w.IP + " would be blocked, but denyd is in dry-run:"
	case len(reasons) > 0:
		verdict = w.IP + " is blocked:"
	}
	return strings.Join(append([]string{verdict}, reasons...), "\n  ") + "\n"
}

func banText(ip string, b daemon.BanView) string {
	text := "banned"
	if b.IP != ip {
		text += " with " + b.IP
	}
	text += " by " + b.Rule + " since " + localTime(b.Since)
	if b.Expires.IsZero() {
		text += ", permanent"
	} else {
		text += " until " + localTime(b.Expires)
	}
	if b.Step > 0 {
		text += fmt.Sprintf(" (step %d)", b.Step)
	}
	return text
}
