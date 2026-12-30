//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// Keeps what is said of the limit.
type testEnclaveMemoryLog struct {
	Logger
	lines []string
}

func (self *testEnclaveMemoryLog) Infof(format string, args ...any) {
	self.lines = append(self.lines, format)
}

func (self *testEnclaveMemoryLog) Warningf(format string, args ...any) {
	self.lines = append(self.lines, format)
}

// ur in an enclave bounds Go's memory by its machine's, once and in one line, or an indexer's heap grows to twice its
// indexes and ends for memory on cpu-1 (TIER-12). A limit of the environment stays, and none is guessed.
func TestEnclaveGoMemoryLimitIsAShareOfTheMachine(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(previous)
	const before = math.MaxInt64
	off := DefaultEnclaveMemorySettings()
	off.GoLimitPercent = 0
	unread := errors.New("no meminfo")
	for _, c := range []struct {
		name     string
		settings *EnclaveMemorySettings
		environ  []string
		machine  int64
		err      error
		limit    int64
	}{
		{name: "cpu-1", machine: 2 << 30, limit: 1_460_288_880},
		{name: "cpu-2", machine: 8 << 30, limit: 5_841_155_522},
		{name: "a machine too small for a share", machine: 600 << 20, limit: 512 << 20},
		{name: "another variable", environ: []string{"GOGC=100", "GOMEMLIMIT="}, machine: 2 << 30, limit: 1_460_288_880},
		{name: "the environment's", environ: []string{"PATH=/usr/bin", "GOMEMLIMIT=1GiB"}, machine: 2 << 30, limit: before},
		{name: "the environment's off", environ: []string{"GOMEMLIMIT=off"}, machine: 2 << 30, limit: before},
		{name: "memory that does not read", err: unread, limit: before},
		{name: "off", settings: off, machine: 2 << 30, limit: before},
	} {
		debug.SetMemoryLimit(before)
		log := &testEnclaveMemoryLog{Logger: NewNoopLogger()}
		SetEnclaveGoMemoryLimit(c.settings, c.environ, func() (int64, error) { return c.machine, c.err }, log)
		if limit := debug.SetMemoryLimit(-1); limit != c.limit {
			t.Errorf("%s: Go may hold %d bytes, want %d", c.name, limit, c.limit)
		}
		if len(log.lines) != 1 {
			t.Errorf("%s: said %d lines: %s", c.name, len(log.lines), strings.Join(log.lines, "; "))
		}
	}
}

// A room's machine is the container it runs in: the VM's memory is other networks' too.
func TestEnclaveMachineMemoryIsTheContainersWhereThatIsLess(t *testing.T) {
	for _, c := range []struct {
		name, ceiling string
		memory        int64
	}{
		{name: "a machine of its own", memory: 64 << 30},
		{name: "no ceiling", ceiling: "max\n", memory: 64 << 30},
		{name: "a room", ceiling: "2147483648\n", memory: 2 << 30},
		{name: "a ceiling past the machine", ceiling: "137438953472\n", memory: 64 << 30},
		{name: "a file that does not read", ceiling: "much\n", memory: 64 << 30},
		{name: "a ceiling of nothing", ceiling: "0\n", memory: 64 << 30},
	} {
		directory := t.TempDir()
		if c.ceiling != "" {
			if err := os.WriteFile(filepath.Join(directory, enclaveCgroupMemoryMaxName), []byte(c.ceiling), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		memory, err := enclaveMachineMemoryOf(func() (int64, error) { return 64 << 30, nil }, directory)
		if err != nil || memory != c.memory {
			t.Errorf("%s: %d bytes, %v, want %d", c.name, memory, err, c.memory)
		}
	}
	unread := errors.New("no meminfo")
	if _, err := enclaveMachineMemoryOf(func() (int64, error) { return 0, unread }, t.TempDir()); !errors.Is(err, unread) {
		t.Errorf("memory that does not read: %v", err)
	}
}
