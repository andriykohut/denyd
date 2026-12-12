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

	"github.com/andriykohut/denyd/internal/config"
	"github.com/andriykohut/denyd/internal/daemon"
	"github.com/andriykohut/denyd/internal/nft"
)

const (
	defaultConfig = "/etc/denyd/denyd.toml"
	stateDir      = "/var/lib/denyd"
	controlSocket = "/run/denyd/control.sock"
)

const usage = `usage: denyd <command> [arguments]

  run [-config file]      run the daemon
  ban <ip> [-for 1d]      ban an address, for good unless -for is given
  unban <ip>              lift a ban
  bans                    list the bans in force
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
		"run":   run,
		"ban":   banIP,
		"unban": unbanIP,
		"bans":  listBans,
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
		Logger:   slog.New(slog.NewTextHandler(os.Stderr, nil)),
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx, controlSocket)
}

func banIP(args []string) error {
	flags := flag.NewFlagSet("ban", flag.ExitOnError)
	var length string
	flags.Func("for", "ban `length`, such as 12h or 1d; permanent when omitted", func(s string) error {
		length = s
		return new(config.Duration).UnmarshalText([]byte(s))
	})
	ip := parseWithIP(flags, args)
	_, err := call(daemon.Request{Cmd: "ban", IP: ip, For: length})
	return err
}

func unbanIP(args []string) error {
	ip := parseWithIP(flag.NewFlagSet("unban", flag.ExitOnError), args)
	_, err := call(daemon.Request{Cmd: "unban", IP: ip})
	return err
}

// parseWithIP parses flags, which may come before or after the one <ip>
// argument, and returns the argument. Anything else is a usage error.
func parseWithIP(flags *flag.FlagSet, args []string) string {
	flags.Parse(args)
	if flags.NArg() == 0 {
		usageExit()
	}
	ip := flags.Arg(0)
	flags.Parse(flags.Args()[1:])
	if flags.NArg() > 0 {
		usageExit()
	}
	return ip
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
			expires = b.Expires.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", b.IP, country, b.Rule, b.Step, expires)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if len(resp.Bans) > 0 {
		fmt.Fprintln(os.Stderr, "IP geolocation by DB-IP")
	}
	return nil
}

func call(req daemon.Request) (daemon.Response, error) {
	resp, err := daemon.Call(controlSocket, req)
	if err == nil && !resp.OK {
		err = errors.New(resp.Error)
	}
	return resp, err
}
