// inside runs in curlcompat's container: it serves the cases' names, runs each script with real curl, and writes what they
// did.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	shell "github.com/urnetwork/sidecar/bash/compat"
	"github.com/urnetwork/sidecar/curl/compat"
)

const root = "/tmp"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "inside:", err)
		os.Exit(1)
	}
}

func run() error {
	asked := struct {
		Tree    string   `json:"tree"`
		Scripts []string `json:"scripts"`
	}{}
	if err := json.NewDecoder(os.Stdin).Decode(&asked); err != nil {
		return err
	}
	server, err := compat.NewServer(time.Now())
	if err != nil {
		return err
	}
	for port, isSecure := range map[string]bool{"80": false, "443": true} {
		listener, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			return err
		}
		go server.Serve(listener, isSecure)
	}
	if err := trust(server.Authority); err != nil {
		return err
	}
	answers := []*shell.Answer{}
	for _, script := range asked.Scripts {
		if err := empty(); err != nil {
			return err
		}
		if made := answer(asked.Tree, "/"); made.Status != 0 || made.Stderr != "" {
			return fmt.Errorf("the tree: %+v", made)
		}
		before, err := snapshot()
		if err != nil {
			return err
		}
		server.Reset()
		made := answer(script, compat.StartFolder)
		after, err := snapshot()
		if err != nil {
			return err
		}
		made.Changes = shell.Changes(before, after)
		answers = append(answers, made)
	}
	return json.NewEncoder(os.Stdout).Encode(answers)
}

// Lets curl take the certificates that the server's authority signed.
func trust(authority []byte) error {
	file, err := os.OpenFile("/etc/ssl/certs/ca-certificates.crt", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, err = file.Write(authority)
	return errors.Join(err, file.Close())
}

func empty() error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func answer(script string, folder string) *shell.Answer {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command := exec.CommandContext(ctx, "bash", "-c", script, "bash")
	command.Dir, command.Stdout, command.Stderr = folder, stdout, stderr
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}, Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	for name, value := range shell.Environment {
		command.Env = append(command.Env, name+"="+value)
	}
	status := 0
	if err := command.Run(); err != nil {
		status = command.ProcessState.ExitCode()
	}
	return &shell.Answer{Stdout: shell.Text(stdout.Bytes()), Stderr: shell.Text(stderr.Bytes()), Status: status}
}

// Every name below the root, with what it is, in the words of package bash/compat.
func snapshot() (map[string]string, error) {
	pathKinds := map[string]string{}
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == root {
			return err
		}
		if entry.IsDir() {
			pathKinds[name] = "folder"
			return nil
		}
		content, err := os.ReadFile(name)
		pathKinds[name] = shell.FileText(content)
		return err
	})
	return pathKinds, err
}
