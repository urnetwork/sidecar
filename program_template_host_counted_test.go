//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// How often a git host counts what a running template asks of it (DESIGN-COMPUTE §41.7; oauth_service_held.go), against a
// host with real git behind it.

package sidecar_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A program proves before and after each thing it does that its repository is still the one approved: two questions to the
// host each time, three once the default branch went on. The host counts the first of each and those whose answer changed,
// and is asked all the same, so a new commit, another name and a refusal are seen by the very next proof.
func TestAProgramsProofsCostTheGitHostOnlyWhatChanged(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	asked := len(world.host.Requests())
	// what the host was asked since the last call, and how many of those count against its hourly limit: it answers 304 to
	// the rest
	count := func() (int, int) {
		t.Helper()
		requests, counted := world.host.Requests()[asked:], 0
		asked += len(requests)
		for _, request := range requests {
			if request.Method != http.MethodGet || !slices.Contains([]string{"repository", "branches", "compare"}, request.Operation) {
				t.Fatalf("a proof asked %s %s", request.Method, request.Path)
			}
			if request.Status != http.StatusNotModified {
				counted++
			}
		}
		return len(requests), counted
	}
	approved := ""
	look := func() string {
		t.Helper()
		name, tip, err := sidecar.TemplateHostLookForTest(t.Context(), world.services, testImportHostRepository, approved)
		if err != nil || name != testImportHostRepository {
			t.Fatalf("%s: %v", name, err)
		}
		return tip
	}

	const proofs = 100
	first := look()
	approved = first
	for range proofs - 1 {
		if tip := look(); tip != first {
			t.Fatalf("a quiet branch moved from %s to %s", first, tip)
		}
	}
	if all, counted := count(); all != 2*proofs || counted != 2 {
		t.Errorf("%d proofs of a quiet repository asked the host %d times, of which it counts %d, not 2", proofs, all, counted)
	}

	commit, err := world.host.Commit(t.Context(), &computetest.FakeGitCommitArgs{Repository: testImportHostRepository, Branch: "main",
		Author: "marc", Message: "Round up", Files: map[string]string{"rates.go": "package api\n\n// rounded up\n"}})
	if err != nil {
		t.Fatal(err)
	}
	if tip := look(); tip != commit || tip == first {
		t.Errorf("the proof after a push reads %s, not %s", tip, commit)
	}
	// the branch went on, so each proof asks a third thing: whether it still holds the approved commit
	for range proofs - 1 {
		look()
	}
	if all, counted := count(); all != 3*proofs || counted < 2 || 3 < counted {
		t.Errorf("%d proofs after a push asked the host %d times, of which it counts %d, not 3 at most", proofs, all, counted)
	}

	// the host's refusal counts, whatever it answered before, and so does its next word
	if _, err := world.host.AddFault(&computetest.FakeGitFault{Kind: computetest.FakeGitFaultRefuse, Operation: "branches", Status: http.StatusForbidden, Message: "synthetic refusal"}); err != nil {
		t.Fatal(err)
	}
	if _, tip, err := sidecar.TemplateHostLookForTest(t.Context(), world.services, testImportHostRepository, approved); err == nil {
		t.Errorf("a refused read of the branch answered %s", tip)
	}
	if tip := look(); tip != commit {
		t.Errorf("after the refusal the branch is at %s", tip)
	}
	if err := world.host.RenameRepository(testImportHostRepository, "acme/api-old"); err != nil {
		t.Fatal(err)
	}
	if name, tip, err := sidecar.TemplateHostLookForTest(t.Context(), world.services, testImportHostRepository, approved); err == nil {
		t.Errorf("a renamed repository still answers as %s at %s", name, tip)
	}
}
