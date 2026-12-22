//go:build darwin

// The processes the leftovers check looks through, from ps (case_close_leftovers.go).

package sidecartest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// This user's processes, by pid, without the ps that lists them.
func caseProcesses() (map[int]*caseProcess, error) {
	var out bytes.Buffer
	command := exec.Command("/bin/ps", "-x", "-o", "pid=,ppid=,stat=,command=", "-U", strconv.Itoa(os.Getuid()))
	command.Stdout = &out
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("ps: %w", err)
	}
	processes := []*caseProcess{}
	for _, line := range strings.Split(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, pidErr := strconv.Atoi(fields[0])
		parentPid, parentPidErr := strconv.Atoi(fields[1])
		if pidErr != nil || parentPidErr != nil || pid == command.Process.Pid {
			continue
		}
		processes = append(processes, &caseProcess{
			pid: pid, parentPid: parentPid, zombie: strings.HasPrefix(fields[2], "Z"), command: strings.Join(fields[3:], " "),
		})
	}
	return caseProcessesByPid(processes), nil
}
