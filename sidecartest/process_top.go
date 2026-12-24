//go:build !js && !ios && !android && !sdk_mobile_bind

// The processes a test's daemon reads its callers' ancestry from. An agent that runs the tests stands above them, and
// its harness's program would make every caller here the agent's (§16.6), so the test's own process is the top.

package sidecartest

import (
	"os"

	"github.com/urnetwork/sidecar"
)

func init() {
	testSidecarProcesses = ProcessesFrom(os.Getpid())
}

// The system's processes with topPid's at the top, as a terminal's shell is: it has no starter.
func ProcessesFrom(topPid int) sidecar.ProcessTable {
	return &topProcessTable{system: sidecar.SystemProcessTable(), topPid: topPid}
}

type topProcessTable struct {
	system sidecar.ProcessTable
	topPid int
}

func (self *topProcessTable) Process(pid int) (*sidecar.ProcessInfo, error) {
	process, err := self.system.Process(pid)
	if err != nil {
		return nil, err
	}
	if pid == self.topPid {
		process.ParentPid = 1
	}
	return process, nil
}
