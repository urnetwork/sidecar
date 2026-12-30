//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A find beside its workers. Not in a browser's build: a page has one processor, so a find there starts no worker and makes
// each pass itself (fileFinder).

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// FILE-2. A worker that lost its processor in the middle of a pass holds no find up: the find makes the pass itself and
// answers, each name counted once, while the worker still stands there.
func TestFileFindWaitsForNoWorker(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	rows := []*fileCandidate{}
	for i := range 64 {
		name := fmt.Sprintf("notes-%02d.md", i)
		rows = append(rows, &fileCandidate{file: &FileName{Path: name, Kind: "file", FileId: NewId()}, folded: fileFoldName(name)})
	}
	set := newFileNameSet(fileScope{}, "", rows...)
	stalled, release := make(chan struct{}), make(chan struct{})
	var stall sync.Once
	set.deny = func(string) bool {
		pcs := make([]uintptr, 32)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
		for {
			frame, more := frames.Next()
			if strings.HasSuffix(frame.Function, ".findFileNames") {
				// the find's own goroutine goes on once a worker stands still
				<-stalled
				return false
			}
			if !more {
				break
			}
		}
		stall.Do(func() {
			close(stalled)
			<-release
		})
		return false
	}
	settings := DefaultFileFindSettings()
	settings.PassNameCount = 4
	answered := make(chan string, 1)
	go func() {
		out, err := findFileNames(t.Context(), FileFindArgs{Query: "notes"}, settings, time.Unix(978307200, 0), []*fileNameSet{set}, &fileFindAccess{})
		if err != nil {
			answered <- err.Error()
			return
		}
		answered <- fmt.Sprintf("%d listed, %d more", len(out.Files), out.Remaining)
	}()
	select {
	case got := <-answered:
		if got != "20 listed, 44 more" {
			t.Errorf("the find answered %s", got)
		}
	case <-time.After(time.Minute):
		t.Error("the find waits for the worker")
	}
	close(release)
}
