//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// Go uses the threads it has before it makes another. So of more goroutines than the process has threads, each holding
// its own at once, one would hold the first thread, which never ends.
func TestEndingThreadIsNeverTheFirst(t *testing.T) {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	threadIds, release := make(chan int), make(chan struct{})
	defer close(release)
	count := len(tasks) + 4*runtime.GOMAXPROCS(0)
	for range count {
		goOnEndingThread(func() {
			threadIds <- unix.Gettid()
			<-release
		})
	}
	seen := map[int]bool{}
	for range count {
		threadId := <-threadIds
		if threadId == unix.Getpid() {
			t.Error("the work is on the program's first thread")
		}
		if seen[threadId] {
			t.Errorf("two goroutines hold thread %d", threadId)
		}
		seen[threadId] = true
	}
}
