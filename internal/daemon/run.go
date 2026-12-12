package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/andriykohut/denyd/internal/follow"
	"github.com/andriykohut/denyd/internal/nft"
)

const (
	maintainEvery        = time.Minute
	flushEvery           = 10 * time.Second
	problemQuiet         = time.Hour
	filePoll             = 250 * time.Millisecond
	followerRestartDelay = 10 * time.Second
	readHeaderTimeout    = 5 * time.Second
	shutdownTimeout      = 5 * time.Second
)

// Run starts the daemon and blocks until ctx is done, then returns nil. It
// returns an error instead when another denyd answers on controlSocket (checked
// before nft is touched), nft is missing, the nft table cannot be set up, a
// listener cannot be opened, or the HTTP server or control socket fails later.
//
// Start-up restores the stored bans into nftables and runs the first Refresh
// before it opens the listeners or follows any log, because until then the
// allowlist is empty and allowlisted visitors would be banned. A failed
// restore or first Refresh is logged and does not stop start-up. In dry-run,
// start-up instead deletes the nft table, if there is one, and nft is not run
// again.
//
// Outside dry-run, hits that have not led to a ban are saved once a minute when
// more have counted, and when Run returns after start-up.
func (d *Daemon) Run(ctx context.Context, controlSocket string) error {
	// prepare rewrites the shared nft table, so a running denyd is detected first.
	if err := removeStaleSocket(controlSocket); err != nil {
		return err
	}
	if err := d.prepare(ctx); err != nil {
		return err
	}
	httpLn, err := listenHTTP(d.cfg.HTTP.Listen)
	if err != nil {
		return err
	}
	controlLn, err := listenUnix(controlSocket, controlMode)
	if err != nil {
		httpLn.Close()
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Buffered so a server that fails while Run is shutting down never blocks.
	failed := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() { failed <- d.serveHTTP(ctx, httpLn) })
	wg.Go(func() { failed <- d.serveControl(ctx, controlLn) })
	for source := range d.rules {
		wg.Go(func() { d.followSource(ctx, source) })
	}
	wg.Go(func() { every(ctx, maintainEvery, func(now time.Time) { d.maintain(ctx, now) }) })
	if d.notifier != nil {
		wg.Go(func() { every(ctx, flushEvery, d.flushNotifications) })
	}

	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	cancel()
	wg.Wait()
	d.saveState(time.Now())
	return err
}

func (d *Daemon) prepare(ctx context.Context) error {
	if d.cfg.DryRun {
		// A table left by an enforcing run would go on dropping traffic. The error
		// is ignored because the table, or nft itself, may well be missing.
		if d.nft(nft.DeleteTable()) == nil {
			d.log.Info("removed the nft table inet denyd, as dry-run enforces nothing")
		}
	} else {
		if err := nft.Available(); err != nil {
			return fmt.Errorf("nft not found: %w", err)
		}
		if err := d.nft(nft.Setup()); err != nil {
			return fmt.Errorf("create nft table: %w", err)
		}
	}
	now := time.Now()
	// A failed push is already a problem, and the next Refresh pushes again.
	_ = d.pushBans(d.engine.Active(now), now)
	if err := d.Refresh(ctx, now); err != nil {
		d.log.Warn("refresh", "err", err)
	}
	return nil
}

func every(ctx context.Context, interval time.Duration, f func(now time.Time)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			f(now)
		}
	}
}

func (d *Daemon) maintain(ctx context.Context, now time.Time) {
	if err := d.Refresh(ctx, now); err != nil {
		d.log.Warn("refresh", "err", err)
	}
	if len(d.engine.Sweep(now)) > 0 || d.engine.HitsUnsaved() {
		d.saveState(now)
	}
	for _, e := range d.requestProblems.Expire(now, problemQuiet) {
		d.report(e, now)
	}
}

func (d *Daemon) flushNotifications(now time.Time) {
	if body, ok := d.notifier.Flush(now); ok {
		go d.post(body)
	}
}

// followSource feeds the lines of source to Observe until ctx is done. A
// follower that stops, even without an error, is started again after
// followerRestartDelay; lines logged in between are lost. A log file that does
// not exist is waited for, with a warning, since its path may be misspelt.
func (d *Daemon) followSource(ctx context.Context, source string) {
	if source != "journald" {
		if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
			d.log.Warn("log file does not exist, waiting for it", "source", source)
		}
	}
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		for {
			err := followLines(ctx, source, lines)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				d.log.Error("log follower stopped", "source", source, "err", err)
			} else {
				d.log.Warn("log follower exited", "source", source)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(followerRestartDelay):
			}
		}
	}()
	for line := range lines {
		d.Observe(source, line, time.Now())
	}
}

func followLines(ctx context.Context, source string, out chan<- []byte) error {
	if source == "journald" {
		return follow.Journald(ctx, out)
	}
	return follow.File(ctx, source, filePoll, out)
}

// listenHTTP listens on a "host:port" TCP address or on "unix:<path>". Any
// local user may connect to the Unix socket, as to loopback TCP, so a reverse
// proxy that runs unprivileged can reach it; HTTP has no write actions.
func listenHTTP(listen string) (net.Listener, error) {
	path, isUnix := strings.CutPrefix(listen, "unix:")
	if !isUnix {
		return net.Listen("tcp", listen)
	}
	return listenUnix(path, 0o666)
}

// listenUnix listens on a Unix socket at path with mode perm, replacing a
// socket left by an earlier run. It fails if path holds anything else, or a
// socket that a running process still answers on.
func listenUnix(path string, perm os.FileMode) (net.Listener, error) {
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, perm); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return fmt.Errorf("%s is in use by a running denyd", path)
	}
	return os.Remove(path)
}

func (d *Daemon) serveHTTP(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: d.Handler(), ReadHeaderTimeout: readHeaderTimeout}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if srv.Shutdown(shutdown) != nil {
			srv.Close()
		}
		return nil
	}
}
