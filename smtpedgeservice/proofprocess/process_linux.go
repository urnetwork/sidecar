package proofprocess

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// The child's niceness: the edge's own work goes first.
const childNiceness = 10

// Descriptors a check may hold: its pipes and what Go's runtime opens for itself.
const childFileMaxCount = 32

// Keeps a child's output to what an answer can be: a write past it fails, which ends the child.
type answerWriter struct {
	answer bytes.Buffer
}

var errAnswerTooLong = errors.New("the check wrote more than an answer")

func (self *answerWriter) Write(p []byte) (int, error) {
	if 1 < self.answer.Len()+len(p) {
		return 0, errAnswerTooLong
	}
	return self.answer.Write(p)
}

// Runs one child to its end and returns what it wrote. The process is gone when it returns, whatever it answered.
func (self *Checker) run(ctx context.Context, head *header, statement []byte, proof []byte) ([]byte, error) {
	// the kernel sends Pdeathsig when the thread that started the child ends, so this one stays until it has
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	output := &answerWriter{}
	command := exec.CommandContext(ctx, self.settings.Path, self.settings.Args...)
	command.Dir = "/"
	// one core a check, and no trace of what it held when it ends badly
	command.Env = []string{"GOMAXPROCS=1", "GOTRACEBACK=none"}
	command.Stdin = io.MultiReader(bytes.NewReader(head.encode()), bytes.NewReader(statement), bytes.NewReader(proof))
	command.Stdout = output
	command.WaitDelay = self.settings.CloseTimeout
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Run(); err != nil {
		return nil, err
	}
	return output.answer.Bytes(), nil
}

// Puts head's limits on this process and all it starts, before it reads anything a sender chose.
func limitSelf(head *header) error {
	// the first to go when the machine is out of memory: the edge holds the connections
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0); err != nil {
		return err
	}
	// a priority is a thread's on Linux, and a thread's own goes to those it starts
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return err
	}
	for _, task := range tasks {
		threadId, err := strconv.Atoi(task.Name())
		if err != nil {
			return err
		}
		if err := unix.Setpriority(unix.PRIO_PROCESS, threadId, childNiceness); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	// the collector works harder near three quarters of the limit rather than the process ending at it
	debug.SetMemoryLimit(int64(head.memoryByteCount / 4 * 3))
	for _, limit := range []struct {
		resource int
		value    uint64
	}{
		{resource: unix.RLIMIT_CORE, value: 0},
		{resource: unix.RLIMIT_FSIZE, value: 0},
		{resource: unix.RLIMIT_NOFILE, value: childFileMaxCount},
		{resource: unix.RLIMIT_CPU, value: uint64(head.cpuSeconds)},
		{resource: unix.RLIMIT_DATA, value: head.memoryByteCount},
	} {
		if err := unix.Setrlimit(limit.resource, &unix.Rlimit{Cur: limit.value, Max: limit.value}); err != nil {
			return fmt.Errorf("limit %d: %w", limit.resource, err)
		}
	}
	return nil
}
