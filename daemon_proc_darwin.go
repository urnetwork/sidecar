//go:build darwin && (!ios || macos) && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The process table on macOS (daemon_proc.go): kern.proc.pid's kinfo_proc, its p_comm, e_ppid, e_pgid and p_starttime,
// so a start time is Unix milliseconds, and getsid for the session. The peer's pid is LOCAL_PEERPID's.

package sidecar

import (
	"bytes"
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// A process whose parent exits is given another.
const processKeepsExitedParent = false

// The environment of a program with the restricted code signing flag is left out: Apple's own, a person's zsh among
// them (XNU's sysctl_procargsx).
const processHidesEnvironment = true

// The process of pid, from the kernel.
func systemProcess(pid int) (*ProcessInfo, error) {
	kinfo, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kinfo == nil || int(kinfo.Proc.P_pid) != pid {
		// a pid with no process answers a zeroed entry rather than an error
		return nil, ErrProcessUnknown
	}
	name := kinfo.Proc.P_comm[:]
	if end := bytes.IndexByte(name, 0); 0 <= end {
		name = name[:end]
	}
	startTime := kinfo.Proc.P_starttime
	sessionPid, err := unix.Getsid(pid)
	if err != nil {
		// it ended meanwhile
		return nil, ErrProcessUnknown
	}
	return &ProcessInfo{
		Identity: ProcessIdentity{
			Pid:         pid,
			StartMillis: int64(startTime.Sec)*1000 + int64(startTime.Usec)/1000,
		},
		ParentPid:  int(kinfo.Eproc.Ppid),
		GroupPid:   int(kinfo.Eproc.Pgid),
		SessionPid: sessionPid,
		Name:       string(name),
	}, nil
}

// The mark in pid's environment, from kern.procargs2.
func systemProcessMark(pid int) (string, error) {
	arguments, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", ErrProcessUnknown
	}
	defer clear(arguments)
	environment, err := procArgumentsEnvironment(arguments)
	if err != nil {
		return "", err
	}
	return environmentMark(environment), nil
}

// The pid at conn's other end, by LOCAL_PEERPID; 0 when it cannot be read.
func daemonPeerPid(conn net.Conn) int {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	pidErr := errors.New("unread")
	if err := raw.Control(func(fd uintptr) {
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil || pidErr != nil {
		return 0
	}
	return pid
}
