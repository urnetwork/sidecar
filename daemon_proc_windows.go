//go:build windows && !sdk_mobile_bind

// The process table on Windows (daemon_proc.go): a Toolhelp snapshot's entry for the pid, its executable and its
// parent's pid, and GetProcessTimes' creation time, so a start time is Unix milliseconds. Windows keeps a parent's pid
// after the parent exits and hands it out again, which daemon_proc.go's start-time rule catches. A process this user
// may not query has no start time, so it reads unknown and ends a walk there. A process's environment is read from its
// memory, through its PEB. The peer's pid is the pipe client's.

package sidecar

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A process keeps the pid of a parent that exited, so Explorer, whose starter always has, has no parent that reads.
const processKeepsExitedParent = true

// The memory of a program that a person runs as administrator does not read to a daemon that is not.
const processHidesEnvironment = true

// The most bytes of a process's environment systemProcessMark reads.
const processEnvironmentByteCount = 4 * 1024 * 1024

// The mark in pid's environment, as the process holds it now: the block its PEB's process parameters name. The fields'
// places are x/sys's; what they hold is read as numbers, since another process's addresses are no pointers of this one.
// ErrProcessUnknown where one does not read, also since the process moved its block meanwhile.
func systemProcessMark(pid int) (string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return "", ErrProcessUnknown
	}
	defer windows.CloseHandle(handle)
	const wordByteCount = unsafe.Sizeof(uintptr(0))
	basic := [unsafe.Sizeof(windows.PROCESS_BASIC_INFORMATION{}) / wordByteCount]uintptr{}
	if err := windows.NtQueryInformationProcess(handle, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), nil); err != nil {
		return "", ErrProcessUnknown
	}
	read := func(address uintptr, buffer *byte, byteCount uintptr) error {
		readByteCount := uintptr(0)
		if address == 0 {
			return ErrProcessUnknown
		}
		if err := windows.ReadProcessMemory(handle, address, buffer, byteCount, &readByteCount); err != nil || readByteCount != byteCount {
			return ErrProcessUnknown
		}
		return nil
	}
	readWord := func(address uintptr) (uintptr, error) {
		word := uintptr(0)
		err := read(address, (*byte)(unsafe.Pointer(&word)), wordByteCount)
		return word, err
	}
	peb := basic[unsafe.Offsetof(windows.PROCESS_BASIC_INFORMATION{}.PebBaseAddress)/wordByteCount]
	if peb == 0 {
		return "", ErrProcessUnknown
	}
	parameters, err := readWord(peb + unsafe.Offsetof(windows.PEB{}.ProcessParameters))
	if err != nil || parameters == 0 {
		return "", ErrProcessUnknown
	}
	block, err := readWord(parameters + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.Environment))
	if err != nil {
		return "", err
	}
	byteCount, err := readWord(parameters + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.EnvironmentSize))
	if err != nil || byteCount == 0 || processEnvironmentByteCount < byteCount {
		return "", ErrProcessUnknown
	}
	environment := make([]byte, byteCount)
	defer clear(environment)
	if err := read(block, &environment[0], byteCount); err != nil {
		return "", err
	}
	entries := utf16Environment(environment)
	defer clear(entries)
	return environmentMark(entries), nil
}

// The process of pid, from a snapshot and its handle's times.
func systemProcess(pid int) (*ProcessInfo, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, ErrProcessUnknown
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{}
	entry.Size = uint32(unsafe.Sizeof(entry))
	found := false
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if int(entry.ProcessID) == pid {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrProcessUnknown
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil, ErrProcessUnknown
	}
	defer windows.CloseHandle(handle)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return nil, ErrProcessUnknown
	}
	return &ProcessInfo{
		Identity:  ProcessIdentity{Pid: pid, StartMillis: creation.Nanoseconds() / 1000000},
		ParentPid: int(entry.ParentProcessID),
		Name:      processBaseName(windows.UTF16ToString(entry.ExeFile[:])),
	}, nil
}

// The pid at conn's other end, the pipe's client; 0 when it cannot be read.
func daemonPeerPid(conn net.Conn) int {
	file, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(file.Fd()), &pid); err != nil {
		return 0
	}
	return int(pid)
}
