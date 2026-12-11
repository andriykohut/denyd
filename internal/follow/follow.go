// Package follow delivers log lines from plain files and from journald, one
// follower per log source.
package follow

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	readSize = 32 << 10
	maxLine  = 1 << 20
)

var newline = []byte("\n")

// File sends every complete line appended to path to out, without its newline,
// and returns nil once ctx is done. Each line is a new slice the receiver owns.
//
// A file that exists when File starts is followed from its current end; one
// that appears later, including after a rotation, is read from its first byte.
// A line is held back until its newline arrives, and a line longer than 1 MiB
// is dropped. The path is polled, so a file truncated in place (copytruncate)
// is noticed only while it is shorter than what was already read, and the
// unterminated last line of a rotated file is lost.
//
// A missing path is not an error; any other failure to open or read it is.
func File(ctx context.Context, path string, poll time.Duration, out chan<- []byte) error {
	t := &tail{path: path, out: out, buf: make([]byte, readSize)}
	defer t.close()
	if err := t.open(io.SeekEnd); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if err := t.poll(ctx); err != nil && ctx.Err() == nil {
			return err
		}
	}
}

type tail struct {
	path     string
	out      chan<- []byte
	file     *os.File
	buf      []byte
	pending  []byte
	dropping bool
}

func (t *tail) open(whence int) error {
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, whence); err != nil {
		f.Close()
		return err
	}
	t.file, t.pending, t.dropping = f, nil, false
	return nil
}

func (t *tail) close() {
	if t.file != nil {
		t.file.Close()
		t.file = nil
	}
}

func (t *tail) poll(ctx context.Context) error {
	if t.file == nil {
		if err := t.open(io.SeekStart); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	rotated, err := t.rotated()
	if err != nil {
		return err
	}
	truncated, err := t.truncated()
	if err != nil {
		return err
	}
	if truncated {
		t.close() // the next poll reopens the path from its start
		return nil
	}
	if err := t.drain(ctx); err != nil {
		return err
	}
	if rotated {
		t.close()
	}
	return nil
}

// rotated reports whether path now names a different file than the open one.
// A missing path is not a rotation: the old file stays open until a new one appears.
func (t *tail) rotated() (bool, error) {
	current, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	open, err := t.file.Stat()
	if err != nil {
		return false, err
	}
	return !os.SameFile(open, current), nil
}

func (t *tail) truncated() (bool, error) {
	info, err := t.file.Stat()
	if err != nil {
		return false, err
	}
	offset, err := t.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return false, err
	}
	return info.Size() < offset, nil
}

func (t *tail) drain(ctx context.Context) error {
	for {
		n, err := t.file.Read(t.buf)
		if !t.feed(ctx, t.buf[:n]) {
			return ctx.Err()
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// feed sends the complete lines in chunk and keeps a trailing partial line for the next call.
// It returns false if ctx ended first.
func (t *tail) feed(ctx context.Context, chunk []byte) bool {
	for len(chunk) > 0 {
		text, rest, complete := bytes.Cut(chunk, newline)
		chunk = rest
		if !t.dropping {
			t.pending = append(t.pending, text...)
		}
		if len(t.pending) > maxLine {
			t.pending, t.dropping = nil, true
		}
		if !complete {
			return true
		}
		line, dropped := t.pending, t.dropping
		t.pending, t.dropping = nil, false
		if !dropped && !send(ctx, t.out, line) {
			return false
		}
	}
	return true
}

// Journald sends every journal entry as one line of JSON, starting from entries
// logged after it starts. It returns nil once ctx is done, and an error
// carrying journalctl's stderr if journalctl exits first.
func Journald(ctx context.Context, out chan<- []byte) error {
	cmd := exec.CommandContext(ctx, "journalctl", "--follow", "--lines=0", "--output=json")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// bufio.Scanner would stop at its token limit; journal entries can be longer.
	reader := bufio.NewReader(stdout)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil || !send(ctx, out, bytes.TrimSuffix(line, newline)) {
			break
		}
	}
	cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("journalctl exited (%s): %s", cmd.ProcessState, strings.TrimSpace(stderr.String()))
}

// send delivers line to out, or reports false if ctx ends first.
func send(ctx context.Context, out chan<- []byte, line []byte) bool {
	select {
	case out <- line:
		return true
	case <-ctx.Done():
		return false
	}
}
