//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The device and the enclave a review's row names as its source.

package sidecar

import (
	"context"
	"testing"
)

// A thread store with names for its devices.
type threadNamedStore struct {
	HarnessThreads
	devices  map[Id]string
	enclaves map[Id]string
	// how often an enclave was looked up
	reads int
}

// The devices' names.
func (self *threadNamedStore) threadDeviceNames(context.Context) (map[Id]string, error) {
	return self.devices, nil
}

// Counts the read, and answers the enclave's name.
func (self *threadNamedStore) threadEnclaveName(_ context.Context, device Id) string {
	self.reads++
	return self.enclaves[device]
}

// A session names its harness and its device, a run its device or its enclave, and a folder stays a folder. A name with
// control characters reaches no terminal, and an unnamed device leaves the row as it was.
func TestThreadReviewNamesItsSourcesDevice(t *testing.T) {
	inner, _ := newThreadTestStore(nil)
	laptop, enclave, away := NewId(), NewId(), NewId()
	store := &threadNamedStore{HarnessThreads: inner, devices: map[Id]string{laptop: "dana-laptop\x1b[2J"}, enclaves: map[Id]string{enclave: "build1"}}
	harness := &Harness{}
	harness.threads = &harnessThreads{harness: harness, store: store}
	runId, sessionRunId := NewId(), NewId()
	want := map[string]string{}
	for _, one := range []struct {
		source ThreadSource
		text   string
	}{
		{source: ThreadSource{Kind: ThreadSourceSession, Harness: "claude", Session: "s1", SidecarId: &laptop}, text: "Claude Code on " + HarnessSanitizeLine("dana-laptop\x1b[2J")},
		{source: ThreadSource{Kind: ThreadSourceSession, Harness: "acme", Session: "s2", SidecarId: &laptop}, text: "acme on " + HarnessSanitizeLine("dana-laptop\x1b[2J")},
		{source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId, SidecarId: &enclave}, text: "Run " + threadReviewId(runId) + " in the enclave build1"},
		{source: ThreadSource{Kind: ThreadSourceRun, RunId: &sessionRunId, SidecarId: &away}, text: "Run " + threadReviewId(sessionRunId)},
		{source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/home/dana/src/app", SidecarId: &laptop}, text: "/home/dana/src/app"},
	} {
		filed, err := inner.File(t.Context(), &ThreadFileArgs{Thread: &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: one.text, Next: "merge it",
			Source: one.source, Where: ThreadWhere{Repository: "/repository", Branch: NewId().String()}}})
		if err != nil {
			t.Fatal(err)
		}
		want[threadReviewId(filed.Version.Thread.Id)] = one.text
	}
	for range 2 {
		versions, err := inner.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		review := threadReviewGroups(versions, nil, inner.Now(), inner.Settings(), nil)
		harness.nameThreadSources(t.Context(), review, versions)
		rows := 0
		for _, group := range review.Groups {
			for _, row := range group.Rows {
				rows++
				if row.Source != want[row.Id] {
					t.Errorf("a row's source reads %q, not %q", row.Source, want[row.Id])
				}
			}
		}
		if rows != len(want) {
			t.Fatalf("the review has %d rows, not %d", rows, len(want))
		}
	}
	// the unnamed device is asked for again, the enclave is not
	if store.reads != 3 {
		t.Fatalf("%d enclave names were read", store.reads)
	}
}
