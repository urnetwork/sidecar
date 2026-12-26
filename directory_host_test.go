//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A hosted directory whose statements go to a scripted api, over a network's log.
func newTestHostedDirectory(t *testing.T) (*hostedDirectory, *testActAuthority, *testDeltaApi, *testConfigNet) {
	t.Helper()
	net := newTestConfigNet(t)
	sidecar, authority, deltaApi := newActTestSidecar(t)
	config := &ConfigClient{}
	config.configLog.Store(net.log)
	return &hostedDirectory{sidecar: sidecar, config: config}, authority, deltaApi, net
}

// An approval's grant is the RepoGrant as approved: that repo, subject, role and end, signed with nothing posted, then
// posted once with the bytes signed.
func TestHostedDirectorySignsTheGrantAsApproved(t *testing.T) {
	hosted, _, deltaApi, _ := newTestHostedDirectory(t)
	access := &DirectoryRepoAccess{RepoId: NewId(), Subject: NewId(), Role: uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER), ExpiresMillis: 1893456000000}
	signedBytes, err := hosted.SignRepoAccess(t.Context(), access)
	if err != nil {
		t.Fatal(err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted before the decision was kept", len(posts))
	}
	signed, grant := &bridge.Signed{}, &protocol.RepoGrant{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), grant); err != nil {
		t.Fatal(err)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_REPO_GRANT) || Id(grant.GetRepoId()) != access.RepoId || Id(grant.GetSubject()) != access.Subject ||
		grant.GetRole() != protocol.RepoGrantRole_REPO_GRANT_ROLE_READER || grant.GetExpires() != access.ExpiresMillis {
		t.Fatalf("signed %v", grant)
	}
	position, err := hosted.FileStatement(t.Context(), signedBytes)
	posts := deltaApi.postsSoFar()
	if err != nil || position == 0 || len(posts) != 1 || string(posts[0]) != string(signedBytes) {
		t.Fatalf("position %d, %d posts, %v", position, len(posts), err)
	}
}

// Where the log asks the person's presence, an approval with no check, or with one they put away, signs nothing.
func TestHostedDirectoryAsksThePersonsPresence(t *testing.T) {
	hosted, authority, deltaApi, _ := newTestHostedDirectory(t)
	addTestPresenceKey(t, authority)
	authority.covered[bridge.SignedType_SIGNED_REPO_GRANT] = true
	access := &DirectoryRepoAccess{RepoId: NewId(), Subject: NewId(), Role: uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER)}
	if _, err := hosted.SignRepoAccess(t.Context(), access); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("with no check: %v", err)
	}
	asked := 0
	putAway := context.WithValue(t.Context(), directoryDecideCheckKey{}, SidecarPresenceCheck(func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		asked += 1
		return nil, errors.New("put away")
	}))
	if _, err := hosted.SignRepoAccess(putAway, access); !errors.Is(err, ErrSidecarActPresence) || asked != 1 {
		t.Errorf("put away, asked %d times: %v", asked, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}

// What a directory request doesn't give is never signed, filed or spent: one member's own repo, a worker's ports and a
// socket, and any statement but a RepoGrant.
func TestHostedDirectoryGivesReposAlone(t *testing.T) {
	hosted, _, deltaApi, _ := newTestHostedDirectory(t)
	if _, err := hosted.SignRepoAccess(t.Context(), &DirectoryRepoAccess{RepoId: NewId(), Subject: NewId(), Role: 2, OwnerBound: true}); !errors.Is(err, ErrDirectoryAccessNotGiven) {
		t.Errorf("a member's own repo: %v", err)
	}
	if _, err := hosted.SignReachDecision(t.Context(), nil, NewId(), 0); !errors.Is(err, ErrDirectoryAccessNotGiven) {
		t.Errorf("a reach decision: %v", err)
	}
	if err := hosted.ActivateReach(t.Context(), nil, nil); !errors.Is(err, ErrDirectoryAccessNotGiven) {
		t.Errorf("a reach approval spent: %v", err)
	}
	other, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_ADMIN)})
	if err != nil {
		t.Fatal(err)
	}
	for _, signedBytes := range [][]byte{nil, other, []byte("no statement")} {
		if _, err := hosted.FileStatement(t.Context(), signedBytes); !errors.Is(err, ErrDirectoryAccessNotGiven) {
			t.Errorf("filing another statement: %v", err)
		}
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}

// The asker takes an approval only by the log: the statement's own bytes at its own position.
func TestHostedDirectoryHoldsAStatementByItsLogEntry(t *testing.T) {
	hosted, _, _, net := newTestHostedDirectory(t)
	repoId := net.createGeneralRepo("a project")
	member, _ := net.consentedMember("a teammate")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: member.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	state := net.log.State()
	signed, err := state.StatementAt(state.n)
	if err != nil || signed == nil {
		t.Fatalf("the newest statement: %d bytes, %v", len(signed), err)
	}
	sum := sha256.Sum256(signed)
	held := func(sum []byte, position uint64) bool {
		t.Helper()
		answer, err := hosted.StatementHeld(t.Context(), sum, position)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	if !held(sum[:], state.n) {
		t.Error("the statement at its position is not held")
	}
	if held(sum[:], state.n-1) {
		t.Error("held at another statement's position")
	}
	if held(sum[:], state.n+1) {
		t.Error("held past what this device has read")
	}
	if held(make([]byte, sha256.Size), state.n) {
		t.Error("another statement is held there")
	}
}

// A tool's and a program's call is no person's.
func TestDirectoryPersonCall(t *testing.T) {
	if err := directoryPersonCall(t.Context()); err != nil {
		t.Errorf("a person's call: %v", err)
	}
	tool := context.WithValue(t.Context(), harnessCallContextKey{}, &HarnessCall{})
	for name, ctx := range map[string]context.Context{"a program's": withSidecarProgramCaller(t.Context()), "a tool's": tool} {
		if err := directoryPersonCall(ctx); !errors.Is(err, ErrDirectoryPersonOnly) {
			t.Errorf("%s call: %v", name, err)
		}
	}
}

// A new repo is shown to the team only as its person chose: by the name they gave it, or as private, whose marker keeps
// the choice. The ones a device makes by itself, and mail inboxes, are not.
func TestCreatedRepoShown(t *testing.T) {
	kind := protocol.RepoKind_REPO_KIND_GENERAL
	shown := []*EvsRepoCreated{
		{Kind: kind, DisplayName: "Design notes", Confirmed: true},
		{Kind: kind, Private: true, Confirmed: true},
		{Kind: kind, Private: true},
	}
	unshown := []*EvsRepoCreated{
		nil,
		{Kind: kind},
		{Kind: kind, Confirmed: true},
		{Kind: kind, DisplayName: "Design notes"},
		{Kind: kind, DisplayName: "Support", Confirmed: true, GroupInbox: true},
	}
	for index, created := range shown {
		if !createdRepoShown(created) {
			t.Errorf("choice %d is not kept", index)
		}
	}
	for index, created := range unshown {
		if createdRepoShown(created) {
			t.Errorf("repo %d is shown with nobody's choice", index)
		}
	}
}
