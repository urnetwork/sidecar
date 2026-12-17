//go:build linux && ur_enclave

// The data disk's runner (enclave_datadisk.go's EnclaveDataDiskRunner), built only into ur's enclave build: each of the
// plan's commands as a process of the image's tools, run by its absolute path with an empty environment and no stdin,
// its stdout and stderr kept together up to CommandOutputMaxByteCount, its exit status answered. Nothing secret passes:
// the disk takes no key (§11.9).

package sidecar

import (
	"context"
	"errors"
	"os/exec"
	"sync"
)

// Gives the disk this leg's runner.
func init() {
	enclaveDataDiskBuildRunner = func(settings *EnclaveDataDiskSettings) EnclaveDataDiskRunner {
		return &enclaveDataDiskProcessRunner{settings: settings}
	}
}

// The tools as processes. Safe for concurrent use: each run is its own process.
type enclaveDataDiskProcessRunner struct {
	settings *EnclaveDataDiskSettings
}

// Keeps the first limit bytes written to it and drops the rest.
type enclaveDataDiskOutput struct {
	stateLock sync.Mutex
	limit     int
	kept      []byte
}

// See io.Writer: it never fails, so the process is never stopped by a full buffer.
func (self *enclaveDataDiskOutput) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if room := self.limit - len(self.kept); 0 < room {
		self.kept = append(self.kept, data[:min(room, len(data))]...)
	}
	return len(data), nil
}

// See EnclaveDataDiskRunner.
func (self *enclaveDataDiskProcessRunner) Run(ctx context.Context, argv []string) (*EnclaveDataDiskRun, error) {
	if len(argv) == 0 {
		return nil, errors.New("no command")
	}
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Env = []string{}
	output := &enclaveDataDiskOutput{limit: max(self.settings.CommandOutputMaxByteCount, 0)}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	if exitErr := (*exec.ExitError)(nil); errors.As(err, &exitErr) && ctx.Err() == nil {
		return &EnclaveDataDiskRun{Output: output.kept, ExitCode: exitErr.ExitCode()}, nil
	}
	if err != nil {
		return nil, err
	}
	return &EnclaveDataDiskRun{Output: output.kept}, nil
}
