//go:build linux

// The processes the leftovers check looks through, from /proc (case_close_leftovers.go).

package sidecartest

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// This user's processes, by pid. One that ends while it is read is gone.
func caseProcesses() (map[int]*caseProcess, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	processes := []*caseProcess{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		directory := filepath.Join("/proc", entry.Name())
		info, err := os.Stat(directory)
		if err != nil {
			continue
		}
		if owner, ok := info.Sys().(*syscall.Stat_t); !ok || int(owner.Uid) != os.Getuid() {
			continue
		}
		stat, err := os.ReadFile(filepath.Join(directory, "stat"))
		if err != nil {
			continue
		}
		// pid (name) state ppid ...; the name may hold spaces and parentheses
		nameEnd := bytes.LastIndexByte(stat, ')')
		nameStart := bytes.IndexByte(stat, '(')
		if nameStart < 0 || nameEnd < nameStart {
			continue
		}
		fields := strings.Fields(string(stat[nameEnd+1:]))
		if len(fields) < 2 {
			continue
		}
		parentPid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		command := string(stat[nameStart+1 : nameEnd])
		if line, err := os.ReadFile(filepath.Join(directory, "cmdline")); err == nil && 0 < len(line) {
			command = strings.TrimSpace(string(bytes.ReplaceAll(line, []byte{0}, []byte{' '})))
		}
		process := &caseProcess{pid: pid, parentPid: parentPid, zombie: fields[0] == "Z", command: command}
		// starttime, field 22 of all
		if 19 < len(fields) {
			process.start = fields[19]
		}
		processes = append(processes, process)
	}
	return caseProcessesByPid(processes), nil
}
