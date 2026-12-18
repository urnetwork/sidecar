//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Only repo kinds are relevant to this fixture.
type testHarnessPrivateRepos struct {
	harnessDesignNetwork
	kinds map[Id]protocol.RepoKind
}

// A missing identity is never a verified general repository.
func (self *testHarnessPrivateRepos) RepoKind(id Id) protocol.RepoKind { return self.kinds[id] }

// Grouped mail and vault files still give the private mark. Ordinary
// team and agent repos do not become private merely by being searched.
func TestHarnessPrivateSearchScope(t *testing.T) {
	vault, agent, ordinary := NewId(), NewId(), NewId()
	network := &testHarnessPrivateRepos{kinds: map[Id]protocol.RepoKind{vault: protocol.RepoKind_REPO_KIND_VAULT, agent: protocol.RepoKind_REPO_KIND_AGENT, ordinary: protocol.RepoKind_REPO_KIND_GENERAL}}
	hit := func(id Id) *SearchToolHit {
		return &SearchToolHit{RepoId: id.String(), Doc: SearchToolDoc{Type: "file"}}
	}
	result := &SearchToolResult{Hits: []*SearchToolHit{hit(agent), hit(ordinary)}}
	if private, err := harnessPrivateSearch(network, result); private || err != nil {
		t.Fatal("ordinary", err)
	}
	result.Groups = []*SearchToolGroup{{Top: []*SearchToolHit{hit(vault)}}}
	if private, err := harnessPrivateSearch(network, result); !private || err != nil {
		t.Fatal("vault", err)
	}
	result.Groups[0].Top[0] = &SearchToolHit{Doc: SearchToolDoc{Type: "message"}}
	if private, err := harnessPrivateSearch(network, result); !private || err != nil {
		t.Fatal("mail", err)
	}
	result.Groups[0].Top[0] = hit(NewId())
	if _, err := harnessPrivateSearch(network, result); err == nil {
		t.Fatal("unverified repository")
	}
}

// The same projection hook covers a named node and an opaque part.
// Hidden bodies do not call this hook.
func TestHarnessPrivateSessionRead(t *testing.T) {
	run, role, call := newTestHarnessCrossing(t)
	ctx := t.Context()
	if err := run.Taint(ctx, harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	role.view.mode = EnclaveEgressDirect
	check := harnessPrivateSession(ctx, call)
	if err := check(RecordKindSessionEntry, nil); err != nil {
		t.Fatal(err)
	}
	if marks, err := run.Marks(); err != nil || marks != 0 {
		t.Fatal("unmarked", err)
	}
	body, err := proto.Marshal(&protocol.SessionEntryBody{Marks: uint32(HarnessMarkPrivate)})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob} {
		if err := check(kind, body); !errors.Is(err, ErrConnectionPrivateContainer) {
			t.Fatal("no review", err)
		}
	}
	role.view.mode = EnclaveEgressNone
	if err := check(RecordKindSessionEntry, body); err != nil {
		t.Fatal(err)
	}
	if marks, err := run.Marks(); err != nil || marks&HarnessMarkPrivate == 0 {
		t.Fatal("lost private mark", err)
	}
}
