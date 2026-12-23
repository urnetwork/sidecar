//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The worker that scans an enclave's repositories (DESIGN-COMPUTE §36.8, §36.10) and does the file steps of a Finish, a
// Drop and a Restore there (§36.12, §36.13), started as QD-2070's Git worker is: the measured, read-only ur, as root of
// the agents' own user namespace, so it reads what any of them wrote, with a pipe in, a pipe out and an environment of
// HOME alone.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
)

// Private execution protocol for the packaged, read-only ur binary.
const threadContainerWorkerArg = "--ur-enclave-thread-files"

// Refuses where the plan holds no read-only ur of its own, as the Git worker's plan does.
func threadContainerWorkerSpec(plan *EnclaveContainerPlan) (*EnclaveContainerExec, error) {
	spec, err := gitContainerWorkerSpec(plan, "/", false)
	if err != nil {
		return nil, errThreadContainerWorker
	}
	spec.Argv = []string{spec.Argv[0], threadContainerWorkerArg, fmt.Sprint(plan.UidBase), fmt.Sprint(plan.UidCount)}
	return spec, nil
}

// Runs one worker of the measured container that serves now. A role a test serves has no measured ur to run.
func (self *enclaveHarnessRole) threadContainerRun(ctx context.Context, request []byte, limit int64) ([]byte, error) {
	self.stateLock.Lock()
	service := self.active
	self.stateLock.Unlock()
	if service == nil || !service.measured {
		return nil, errThreadContainerWorker
	}
	container, ok := service.container.(*EnclaveContainer)
	if !ok || container == nil {
		return nil, errThreadContainerWorker
	}
	spec, err := threadContainerWorkerSpec(container.plan)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(service.ctx, cancel)
	defer stop()
	output, err := threadContainerExchange(life, self, spec, request, limit)
	if err != nil && service.ctx.Err() != nil {
		// the container ended, and its disk with it
		return nil, errThreadContainerWorker
	}
	return output, err
}

// The agents' own Git, as `ur git` in the container runs it: the daemon's half holds the credentials and the guard, and
// a push goes out under the enclave's own client and grants (QD-2070). No run is behind it, so it names no agent.
func (self *enclaveHarnessRole) threadContainerGit(ctx context.Context, harness *Harness, directory string, args []string) (*GitResult, error) {
	if harness == nil || harness.container != HarnessContainer(self) {
		return nil, errThreadContainerWorker
	}
	tool := &gitContainerTool{GitTool: NewGitTool(harness, nil)}
	ran, err := tool.run(ctx, nil, &DaemonGitRunParams{Args: args, Dir: directory})
	if err != nil {
		return nil, err
	}
	return &GitResult{Stdout: ran.Stdout, Stderr: ran.Stderr, ExitCode: ran.ExitCode}, nil
}

// The worker has just two pipes. Both close on cancellation, which kills the whole exec leaf, and nothing is read past
// limit and one byte more.
func threadContainerExchange(ctx context.Context, container HarnessContainer, spec *EnclaveContainerExec, request []byte, limit int64) ([]byte, error) {
	requests, send, err := os.Pipe()
	if err != nil {
		return nil, errThreadContainerScan
	}
	defer send.Close()
	replies, answer, err := os.Pipe()
	if err != nil {
		requests.Close()
		return nil, errThreadContainerScan
	}
	defer replies.Close()
	spec.Stdin, spec.Stdout = requests, answer
	process, err := container.Exec(ctx, spec)
	requests.Close()
	answer.Close()
	if err != nil {
		return nil, errThreadContainerScan
	}
	stop := context.AfterFunc(ctx, func() {
		send.Close()
		replies.Close()
		process.Kill()
	})
	defer stop()
	written := make(chan struct{})
	go func() {
		defer close(written)
		// a worker that ends early leaves a broken pipe, and its exit says so
		io.Copy(send, bytes.NewReader(request))
		send.Close()
	}()
	output, readErr := io.ReadAll(io.LimitReader(replies, limit+1))
	if readErr != nil || limit < int64(len(output)) {
		process.Kill()
	}
	send.Close()
	replies.Close()
	<-written
	code, err := process.Wait()
	if readErr != nil || err != nil || code != 0 || ctx.Err() != nil {
		return output, errThreadContainerScan
	}
	return output, nil
}
