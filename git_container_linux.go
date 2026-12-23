//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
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
	registerEnclaveContainerSocketMethod(DaemonModeControl, DaemonMethodGitRun)
	gitGuestTool = func(tool *GitTool) HarnessTool { return &gitContainerTool{GitTool: tool} }
}

// Refuse on a normal host, in the daemon's initial user namespace,
// with a terminal or when the container's private uid map changed.
func runGitContainerWorker(args []string) error {
	if len(args) != 4 || os.Geteuid() != 0 {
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
	if len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[1] != args[2] || fields[2] != args[3] {
		return errGitPipe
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
	return serveGitPipe(files, gitContainerStores(gitContainerStoreRoot), os.Stdin, os.Stdout)
}
