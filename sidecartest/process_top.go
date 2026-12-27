//go:build !js && !ios && !android && !sdk_mobile_bind

// The processes a test's Sidecars read their callers' ancestry from. An agent that runs the tests stands above them, and
// its harness's program and mark would make every caller here the agent's (§16.6), so the test's own process is the top.

package sidecartest

import (
	"os"

	"github.com/urnetwork/sidecar"
)

func init() {
	ownProcesses = ProcessesFrom(os.Getpid())
}

// The system's processes with topPid's at the top, as a terminal's shell is: it has no starter and leads its group and
// its session, and so its own starters and leaders lead nobody. Its environment has no mark.
func ProcessesFrom(topPid int) sidecar.ProcessTable {
	return &topProcessTable{system: sidecar.SystemProcessTable(), topPid: topPid}
}

// What a test's daemon reads its callers' ancestry by: the defaults, over ProcessesFrom of topPid, so that whoever runs
// the tests, a person or an agent, is no part of what they show.
func IngestFrom(topPid int) *sidecar.SidecarIngestSettings {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.Processes = ProcessesFrom(topPid)
	return ingest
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
	top, err := self.system.Process(self.topPid)
	if err != nil {
		// the top has ended, and what it started stands alone
		return process, nil
	}
	if process.GroupPid == top.GroupPid {
		process.GroupPid = self.topPid
	}
	if process.SessionPid == top.SessionPid {
		process.SessionPid = self.topPid
	}
	if pid == self.topPid {
		process.ParentPid = 1
	}
	return process, nil
}

func (self *topProcessTable) Mark(pid int) (string, error) {
	marks, ok := self.system.(interface{ Mark(pid int) (string, error) })
	if pid == self.topPid || !ok {
		return "", nil
	}
	return marks.Mark(pid)
}
