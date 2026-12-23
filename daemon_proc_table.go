// What the ancestry rules read of a process (daemon_proc.go), as the settings of every build name it.

package sidecar

import "fmt"

// One process, as the ancestry rules tell it from another.
type ProcessIdentity struct {
	Pid         int   `json:"pid"`
	StartMillis int64 `json:"start_millis"`
}

// Whether the identity names a process at all.
func (self ProcessIdentity) Known() bool {
	return 0 < self.Pid
}

// The identity as a key: pid and start time, which name nothing outside this device.
func (self ProcessIdentity) String() string {
	return fmt.Sprintf("%d@%d", self.Pid, self.StartMillis)
}

// One process's place in the tree.
type ProcessInfo struct {
	Identity  ProcessIdentity
	ParentPid int
	// The pids that lead its process group and its session, which name nobody else while it is in them; 0 where the
	// system has neither or does not say.
	GroupPid   int
	SessionPid int
	// The executable's base name as the system reports it: at most 15 bytes on Linux and 16 on macOS.
	Name string
	// The variable that marks it as an agent's program (agent_mark.go), where toldProcessAncestors answered it as the
	// caller or as a leader of the caller's. Empty says nothing.
	Mark string
}

// What reads the process table: the system's (SystemProcessTable), or a test's. Safe for concurrent use.
type ProcessTable interface {
	// The process of pid, or ErrProcessUnknown.
	Process(pid int) (*ProcessInfo, error)
}
