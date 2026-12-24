//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device a store left files the general repos its own island starts with, with nobody asked (DESIGN 11.13.1's move row),
// and nothing else: no other kind, no inbox and no other statement, and no act but that filing's own. It files none where
// the store in use is no island it holds.
func TestLeftRepoCreateFromTheDevicesOwnFiling(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	add := func(own bool, signedType bridge.SignedType, statement proto.Message) error {
		act, err := sidecar.newAct(SidecarActUnconfirmed)
		if err != nil {
			t.Fatal(err)
		}
		act.leftRepo = own
		return act.Add(signedType, statement)
	}
	for kindNumber := range protocol.RepoKind_name {
		kind := protocol.RepoKind(kindNumber)
		if kind == protocol.RepoKind_REPO_KIND_AGENTS || kind == protocol.RepoKind_REPO_KIND_AGENT {
			// a registration's, which any mode signs
			continue
		}
		for _, own := range []bool{true, false} {
			for _, inbox := range []protocol.RepoInbox{protocol.RepoInbox_REPO_INBOX_NONE, protocol.RepoInbox_REPO_INBOX_TEAM} {
				err := add(own, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind, Inbox: inbox})
				signs := own && kind == protocol.RepoKind_REPO_KIND_GENERAL && inbox == protocol.RepoInbox_REPO_INBOX_NONE
				if signs && err != nil || !signs && !errors.Is(err, ErrSidecarActMode) {
					t.Errorf("own %t, kind %s, inbox %s: %v", own, kind, inbox, err)
				}
			}
		}
	}
	if err := add(true, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: NewId().Bytes()}); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("the filing deletes: %v", err)
	}
	if sidecar.storageJoinHoldsIsland() {
		t.Fatal("the store in use is this device's island already")
	}
	create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	if err := sidecar.fileLeftRepo(t.Context(), bridge.SignedType_SIGNED_REPO_CREATE, create); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a repo is filed unasked on another's store: %v", err)
	}
}
