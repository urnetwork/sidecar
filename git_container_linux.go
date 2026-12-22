//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"os"
	"strconv"
	"strings"
)

// Hand over only this internal worker invocation, before normal CLI
// startup. Its input and output are anonymous pipes, never a listener.
func init() {
	if len(os.Args) >= 2 && os.Args[1] == gitContainerWorkerArg {
		if runGitContainerWorker(os.Args[2:]) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == threadContainerWorkerArg {
		if runThreadContainerWorker(os.Args[2:]) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	registerEnclaveContainerSocketMethod(DaemonModeControl, DaemonMethodGitRun)
	gitGuestTool = func(tool *GitTool) HarnessTool { return &gitContainerTool{GitTool: tool} }
}

// Refuse on a normal host, in the daemon's initial user namespace,
// with a terminal or when the container's private uid map changed.
func gitContainerWorkerAdmitted(uidBase string, uidCount string) error {
	if os.Geteuid() != 0 {
		return errGitPipe
	}
	for _, file := range []*os.File{os.Stdin, os.Stdout} {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			return errGitPipe
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return errGitPipe
	}
	fields := strings.Fields(string(mapping))
	if len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[1] != uidBase || fields[2] != uidCount {
		return errGitPipe
	}
	return nil
}

// Scan the agents' repositories, or do one step of the person's decision on a thread, and answer on the pipe
// (thread_scan_container.go, thread_container_work.go).
func runThreadContainerWorker(args []string) error {
	if len(args) != 2 {
		return errThreadContainerWorker
	}
	if err := gitContainerWorkerAdmitted(args[0], args[1]); err != nil {
		return err
	}
	return serveThreadContainer(context.Background(), "/", os.Stdin, os.Stdout)
}

// Serve one worktree of the agents' to the daemon's Git porcelain.
func runGitContainerWorker(args []string) error {
	if len(args) != 4 {
		return errGitPipe
	}
	if err := gitContainerWorkerAdmitted(args[2], args[3]); err != nil {
		return err
	}
	dir, err := gitContainerDir(args[0], &GitParsedArgs{})
	if err != nil {
		return errGitPipe
	}
	create, err := strconv.ParseBool(args[1])
	if err != nil {
		return errGitPipe
	}
	if create {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return errGitPipe
		}
	}
	files, closeFiles, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		return errGitPipe
	}
	defer closeFiles()
	return serveGitPipe(files, os.Stdin, os.Stdout)
}
