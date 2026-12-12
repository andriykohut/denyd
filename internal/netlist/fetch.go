package netlist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const maxDownloadSize = 64 << 20

var gzipMagic = []byte{0x1f, 0x8b}

type Parser func(io.Reader) ([]Range, error)

// DBIPURL returns the download URL of the DB-IP country file for the month of t (UTC).
func DBIPURL(t time.Time) string {
	return fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz", t.UTC().Format("2006-01"))
}

// Refresh returns the ranges of the list stored at path after trying to update
// it from url. It downloads when path is missing, has no ranges or cannot be
// parsed, or when every is positive and the file is older than every or dated
// in the future.
//
// A download replaces the stored copy only if it answers 200, parses, has at
// least one range and at least half as many ranges as the stored copy. Otherwise
// the stored copy is kept and its ranges are returned together with the error,
// so callers can log the failure and carry on. A stored copy that cannot be
// parsed counts as empty. The error is nil only when ranges are returned. The
// file is stored as downloaded and a gzip file is decompressed when read.
func Refresh(ctx context.Context, c *http.Client, url, path string, every time.Duration, parse Parser) ([]Range, error) {
	stored, readErr := readRanges(path, parse)
	if !isStale(path, every) && readErr == nil && len(stored) > 0 {
		return stored, nil
	}
	downloaded, err := download(ctx, c, url, path, parse, len(stored))
	if err != nil {
		return stored, fmt.Errorf("download %s: %w", url, err)
	}
	return downloaded, nil
}

func isStale(path string, every time.Duration) bool {
	info, err := os.Stat(path)
	if err != nil {
		return true
	}
	// A future time, as after the clock is set back, must not keep the file forever.
	age := time.Since(info.ModTime())
	return every > 0 && (age < 0 || age > every)
}

// download stages the response in a temporary file beside path, so the final
// rename is atomic and path is untouched when any check fails.
func download(ctx context.Context, c *http.Client, url, path string, parse Parser, storedCount int) ([]Range, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())

	err = fetch(ctx, c, url, tmp)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	rs, err := readRanges(tmp.Name(), parse)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, errors.New("no ranges in the download")
	}
	if 2*len(rs) < storedCount {
		return nil, fmt.Errorf("download has %d ranges, stored copy has %d", len(rs), storedCount)
	}
	return rs, os.Rename(tmp.Name(), path)
}

func fetch(ctx context.Context, c *http.Client, url string, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "denyd")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxDownloadSize+1))
	if err != nil {
		return err
	}
	if n > maxDownloadSize {
		return fmt.Errorf("response is larger than %d MiB", maxDownloadSize>>20)
	}
	return nil
}

func readRanges(path string, parse Parser) ([]Range, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buffered := bufio.NewReader(f)
	var r io.Reader = buffered
	if magic, _ := buffered.Peek(len(gzipMagic)); bytes.Equal(magic, gzipMagic) {
		zr, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	}
	return parse(r)
}
