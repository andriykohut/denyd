package ban

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

type Ban struct {
	Key     netip.Prefix `json:"key"`
	Rule    string       `json:"rule"`
	Since   time.Time    `json:"since"`
	Expires time.Time    `json:"expires"` // zero means permanent
	Step    int          `json:"step"`    // 1-based ladder step, 0 for a manual ban
}

// Record is how many times a key has been banned and when the last ban ended.
type Record struct {
	Key     netip.Prefix `json:"key"`
	Count   int          `json:"count"`
	LastEnd time.Time    `json:"last_end"`
}

// Window is the hits from a key that count toward its next ban by a rule,
// oldest first.
type Window struct {
	Key   netip.Prefix `json:"key"`
	Rule  string       `json:"rule"`
	Times []time.Time  `json:"times"`
}

type State struct {
	Version int      `json:"version"`
	Bans    []Ban    `json:"bans"`
	History []Record `json:"history"`
	Hits    []Window `json:"hits"`
}

// LoadState reads the state file. A missing file gives an empty State and no error.
func LoadState(path string) (State, error) {
	st := State{Version: 1}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return State{}, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("%s: %w", path, err)
	}
	return st, nil
}

// SaveState replaces the state file atomically, so a crash never leaves a
// half-written one. The file is readable by its owner only.
func SaveState(path string, st State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly once the rename has moved it
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
