package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/daemon"
	"github.com/andriykohut/denyd/internal/nft"
)

const (
	defaultConfig = "/etc/denyd/denyd.toml"
	stateDir      = "/var/lib/denyd"
	controlSocket = "/run/denyd/control.sock"

	// dbipCredit goes to stderr with any output that shows a country, as DB-IP's
	// licence asks.
	dbipCredit = "IP geolocation by DB-IP"
)

const usage = `usage: denyd <command> [arguments]

  run [-config file]      run the daemon
  validate [-config file] check the config as run would, then exit
  ban <ip> [-for 1d]      ban an address, for good unless -for is given
  unban <ip>              lift a ban
  bans                    list the bans in force
  why <ip>                say whether an address is blocked, and why
  test [-config file] <rule> <file|->
                          show what a rule matches in a log, - for stdin
`

func main() {
	if len(os.Args) < 2 {
		usageExit()
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	}
	commands := map[string]func(args []string) error{
		"run":      run,
		"validate": validate,
		"ban":      banIP,
		"unban":    unbanIP,
		"bans":     listBans,
		"why":      why,
		"test":     testRule,
	}
	command, ok := commands[os.Args[1]]
	if !ok {
		usageExit()
	}
	if err := command(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "denyd:", err)
		os.Exit(1)
	}
}

func usageExit() {
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
}

func run(args []string) error {
	flags := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := flags.String("config", defaultConfig, "config `file`")
	flags.Parse(args)
	if flags.NArg() > 0 {
		usageExit()
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	d, err := daemon.New(daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
		Nft:      nft.Run,
		Logger:   slog.New(slog.NewTextHandler(os.Stderr, logOptions())),
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx, controlSocket)
}

// validate is `denyd validate`. It returns the error run would give for the
// config, owner and mode included, and nil for a valid one, printing nothing.
// It neither touches nftables nor talks to a running daemon.
func validate(args []string) error {
	flags := flag.NewFlagSet("validate", flag.ExitOnError)
	configPath := flags.String("config", defaultConfig, "config `file`")
	flags.Parse(args)
	if flags.NArg() > 0 {
		usageExit()
	}
	_, err := config.Load(*configPath)
	return err
}

// logOptions leaves out the time when stderr goes to the journal, which
// systemd signals with JOURNAL_STREAM: journald stamps every line itself.
func logOptions() *slog.HandlerOptions {
	if os.Getenv("JOURNAL_STREAM") == "" {
		return nil
	}
	return &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey && len(groups) == 0 {
			return slog.Attr{}
		}
		return a
	}}
}

func banIP(args []string) error {
	flags := flag.NewFlagSet("ban", flag.ExitOnError)
	var length string
	flags.Func("for", "ban `length`, such as 12h or 1d; permanent when omitted", func(s string) error {
		length = s
		_, err := daemon.ParseBanLength(s)
		return err
	})
	ip := parseWithArgs(flags, args, 1)[0]
	_, err := call(daemon.Request{Cmd: "ban", IP: ip, For: length})
	return err
}

func unbanIP(args []string) error {
	ip := parseWithArgs(flag.NewFlagSet("unban", flag.ExitOnError), args, 1)[0]
	_, err := call(daemon.Request{Cmd: "unban", IP: ip})
	return err
}

// parseWithArgs parses flags, which may come before, between or after the n
// positional arguments, and returns the arguments. Anything else is a usage
// error.
func parseWithArgs(flags *flag.FlagSet, args []string, n int) []string {
	var positionals []string
	for range n {
		flags.Parse(args)
		if flags.NArg() == 0 {
			usageExit()
		}
		positionals = append(positionals, flags.Arg(0))
		args = flags.Args()[1:]
	}
	flags.Parse(args)
	if flags.NArg() > 0 {
		usageExit()
	}
	return positionals
}

func listBans(args []string) error {
	flags := flag.NewFlagSet("bans", flag.ExitOnError)
	flags.Parse(args)
	if flags.NArg() > 0 {
		usageExit()
	}

	resp, err := call(daemon.Request{Cmd: "bans"})
	if err != nil {
		return err
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "IP\tCOUNTRY\tRULE\tSTEP\tEXPIRES")
	for _, b := range resp.Bans {
		country, expires := b.Country, "never"
		if country == "" {
			country = "-"
		}
		if !b.Expires.IsZero() {
			expires = localTime(b.Expires)
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", b.IP, country, b.Rule, b.Step, expires)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if len(resp.Bans) > 0 {
		fmt.Fprintln(os.Stderr, dbipCredit)
	}
	return nil
}

func localTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

func call(req daemon.Request) (daemon.Response, error) {
	resp, err := daemon.Call(controlSocket, req)
	if err == nil && !resp.OK {
		err = errors.New(resp.Error)
	}
	return resp, err
}
