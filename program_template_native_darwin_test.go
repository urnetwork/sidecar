//go:build sidecar_testhooks && !ios && !ios_extension && !sidecar_http

// What macOS answers a signal to a process group whose processes have all ended (harness_container_process_testhooks.go),
// as a template's check meets it once its command is over (DESIGN-COMPUTE §41.10).
package sidecar

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// Holds a process of each command's group that has ended and that nothing reaped, from the command's own end on.
type templateUnreapedTestContainer struct {
	*HarnessProcessContainerForTest
	t       *testing.T
	members []*exec.Cmd
}

// The command with its group's other process.
type templateUnreapedTestProcess struct {
	EnclaveContainerProcess
	container *templateUnreapedTestContainer
}

func (self *templateUnreapedTestContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	process, err := self.HarnessProcessContainerForTest.Exec(ctx, spec)
	if err != nil {
		return nil, err
	}
	// the command keeps its group until its Wait, which nobody has called yet, though it may have ended
	member := exec.Command("true")
	member.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: process.Pid()}
	if err := member.Start(); err != nil {
		return nil, errors.Join(err, process.Kill())
	}
	self.members = append(self.members, member)
	return &templateUnreapedTestProcess{EnclaveContainerProcess: process, container: self}, nil
}

// Answers once the command is reaped and the group's other process has ended.
func (self *templateUnreapedTestProcess) Wait() (int, error) {
	code, err := self.EnclaveContainerProcess.Wait()
	guard := time.After(testScaled(30 * time.Second))
	for {
		switch signalErr := syscall.Kill(-self.Pid(), 0); signalErr {
		case nil:
			// the other process is still to end
		case syscall.EPERM:
			return code, err
		default:
			self.container.t.Errorf("a group whose last process is not reaped answered %v", signalErr)
			return code, err
		}
		select {
		case <-guard:
			self.container.t.Error("the group's other process never ended")
			return code, err
		default:
			runtime.Gosched()
		}
	}
}

// A check whose processes have all ended has its answer, also while one of them is not reaped yet: macOS then refuses the
// signal that ends what a command left running, and nothing is left to end.
func TestProgramTemplateCheckAnswersWhileAnEndedProcessIsNotReaped(t *testing.T) {
	container := &templateUnreapedTestContainer{HarnessProcessContainerForTest: NewHarnessProcessContainerForTest(t, t.TempDir()), t: t}
	t.Cleanup(func() {
		for _, member := range container.members {
			if err := member.Wait(); err != nil {
				t.Error(err)
			}
		}
	})
	sandbox := newProgramTemplateSandbox(container, nil, testTemplateNativeSettings(t), "")
	output, exit, err := sandbox.check(t.Context(), map[string]string{"a.txt": "alpha\n"}, &programTemplateTree{},
		ProgramTemplateCheck{Tool: "cat", Version: "1", Command: []string{"cat", "a.txt"}}, nil)
	if err != nil || exit != 0 || string(output) != "alpha\n" {
		t.Fatalf("the check answered %q %d %v", output, exit, err)
	}
	if err := sandbox.Close(); err != nil {
		t.Fatal(err)
	}
}
