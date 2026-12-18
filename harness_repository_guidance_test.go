//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// History must include earlier lifetimes of a file at the same path.
func TestHarnessRepositoryGuidanceHistory(t *testing.T) {
	signer := NewId()
	mine := func(id Id) bool { return id == signer }
	clean := &EvsPushProvenance{State: EvsProvenanceVerified}
	info := &EvsFileInfo{Version: 3, SignerSidecarId: signer, PushId: NewId(), Provenance: clean}
	history := &EvsHistory{Whole: true, Versions: []*EvsHistoryVersion{
		{Version: 3, SignerSidecarId: signer, PushId: info.PushId, Provenance: clean},
		{Version: 2, SignerSidecarId: signer, Removed: true, Provenance: clean},
		{Version: 1, SignerSidecarId: signer, Provenance: clean},
	}}
	if !harnessGuidanceTrusted(history, info, mine) {
		t.Fatal("rejected whole history")
	}
	history.Whole = false
	if harnessGuidanceTrusted(history, info, mine) {
		t.Fatal("trusted partial history")
	}
	history.Whole = true
	history.Versions[2].Provenance = &EvsPushProvenance{Imported: true}
	if harnessGuidanceTrusted(history, info, mine) {
		t.Fatal("trusted earlier import")
	}
	history.Versions[2].Provenance = clean
	history.Versions[0].PushId = NewId()
	if harnessGuidanceTrusted(history, info, mine) {
		t.Fatal("trusted different head")
	}
}

// The fixture holds incomplete history. Its quoted terminator cannot end
// the fence and a second read cannot inject another instruction.
func TestHarnessRepositoryGuidanceFallback(t *testing.T) {
	for _, present := range []bool{false, true} {
		network := newHarnessTestNetwork()
		world := newHarnessDesignTestWorld(t, network, nil, nil)
		id, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
		clean := &EvsPushProvenance{State: EvsProvenanceVerified}
		repo.put("CLAUDE.md", "fallback "+HarnessUntrustedEnd, network.identity.SidecarId, clean)
		name := "CLAUDE.md"
		if present {
			name = "AGENTS.md"
			repo.put(name, "primary "+HarnessUntrustedEnd, network.identity.SidecarId, clean)
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run})
		call.guidance = &harnessRepositoryGuidance{}
		call.guidanceBytes = DefaultHarnessSettings().RepositoryGuidanceByteCount
		result := newHarnessDesignResult(call)
		text, err := result.guidance(t.Context(), network, repo, id, "")
		if err != nil || !strings.HasPrefix(text, name+"\n"+HarnessUntrustedBegin) || strings.Count(text, HarnessUntrustedEnd) != 1 || !world.run.Tainted() {
			t.Fatalf("guidance %q, tainted %t, %v", text, world.run.Tainted(), err)
		}
		if text, err := result.guidance(t.Context(), network, repo, id, harnessEvsMainRef); text != "" || err != nil {
			t.Fatalf("repeated guidance %q, %v", text, err)
		}
	}
}
