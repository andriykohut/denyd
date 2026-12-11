package follow_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andriykohut/denyd/internal/follow"
)

const poll = 10 * time.Millisecond

// start runs File until the test ends. Callers must be inside a synctest bubble: its fake clock
// makes polling deterministic, and synctest.Wait() returns once File has made its first look at the path.
func start(t *testing.T, path string) <-chan []byte {
	t.Helper()
	out := make(chan []byte)
	done := make(chan error)
	go func() { done <- follow.File(t.Context(), path, poll, out) }()
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("File returned %v", err)
		}
	})
	return out
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func expectLines(t *testing.T, out <-chan []byte, want ...string) {
	t.Helper()
	var got []string
	timeout := time.After(2 * time.Second)
	for len(got) < len(want) {
		select {
		case line := <-out:
			got = append(got, string(line))
		case <-timeout:
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFileFollowsAppends(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		appendTo(t, path, "old\n")
		out := start(t, path)
		synctest.Wait()

		appendTo(t, path, "a\nb\n")

		expectLines(t, out, "a", "b")
	})
}

func TestFileAppearsLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		out := start(t, path)
		synctest.Wait()

		appendTo(t, path, "first\n")

		expectLines(t, out, "first")
	})
}

func TestFilePartialLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		out := start(t, path)
		synctest.Wait()

		appendTo(t, path, "par")
		time.Sleep(3 * poll)
		select {
		case line := <-out:
			t.Fatalf("delivered %q before its newline", line)
		default:
		}

		appendTo(t, path, "tial\n")
		expectLines(t, out, "partial")
	})
}

func TestFileRenameRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		out := start(t, path)
		synctest.Wait()
		appendTo(t, path, "x\n")
		expectLines(t, out, "x")

		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		appendTo(t, path+".1", "y\n")
		appendTo(t, path, "z\n")

		expectLines(t, out, "y", "z")
	})
}

func TestFileCopyTruncate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		out := start(t, path)
		synctest.Wait()
		appendTo(t, path, "before truncation\n")
		expectLines(t, out, "before truncation")

		if err := os.Truncate(path, 0); err != nil {
			t.Fatal(err)
		}
		appendTo(t, path, "after\n")

		expectLines(t, out, "after")
	})
}

func TestFileDropsOversizedLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.log")
		out := start(t, path)
		synctest.Wait()

		appendTo(t, path, strings.Repeat("a", 2<<20)+"\nnext\n")

		expectLines(t, out, "next")
	})
}
