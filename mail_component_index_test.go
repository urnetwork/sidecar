//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mail component's own looks (mail_component_index.go) at a group inbox that a real store holds: none by a build
// that writes no index, then the one build that old mail needs, and nothing more at the looks after it.
func TestMailComponentBuildsTheIndexOfOldMail(t *testing.T) {
	index := newMailIndexTestWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	// a build of before the index
	index.writer.test.client.settings.MaxFormat = EvsRepoFormat1
	for _, subject := range []string{"Old ledger", "Older ledger"} {
		index.deposit(testMailIngestMessage(subject, "turnips counted in the spring"))
		if pass := index.ingest(); pass.Ingested != 1 {
			t.Fatalf("%s: pass %+v", subject, pass)
		}
	}
	inboxId := index.writer.world.repoId

	world := newMailClientTestWorld(t)
	if err := world.repos.file(world.device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		RepoId: inboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	}); err != nil {
		t.Fatal(err)
	}
	client := world.newClient()
	clock := index.writer.test.clock
	client.clock = clock
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	binding.Evs = index.writer.test.client
	if repoIds := client.trashRepoIds(binding.Engine.State(), &MailEraseAclAuthority{Engine: binding.Engine, Clock: clock}); !slices.Contains(repoIds, inboxId) {
		t.Fatalf("the device administers %v, not the inbox", repoIds)
	}
	lookTimes := map[Id]time.Time{}
	builtThrough := func() uint64 {
		t.Helper()
		status, err := index.writer.repo.IndexStatus(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		through := uint64(0)
		for _, root := range status.Roots {
			through = max(through, root.BuiltThrough)
		}
		return through
	}
	client.passIndexBuild(t.Context(), lookTimes)
	if through := builtThrough(); through != 0 || len(lookTimes) != 0 {
		t.Fatalf("built through %d by a build that writes no index, looks %v", through, lookTimes)
	}

	index.writer.test.client.settings.MaxFormat = EvsRepoFormat2
	client.passIndexBuild(t.Context(), lookTimes)
	first := builtThrough()
	if first == 0 {
		t.Fatalf("the old mail is in no index after a look: %s", world.log.lines)
	}
	clock.advance(2 * client.settings.IndexLookInterval)
	client.passIndexBuild(t.Context(), lookTimes)
	if again := builtThrough(); again != first {
		t.Fatalf("built through %d again after %d", again, first)
	}
}
