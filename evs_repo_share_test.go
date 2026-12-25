//go:build !ios_extension

package sidecar

// The statement that shares a repo, by its kind (evs_repo_share.go).

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// ur mount share's act: a repo that takes grants gets one of the role asked, unless one that gives it stands; an
// owner-bound repo gets an EvsShare, for reading alone. Nothing but the statement is sent.
func TestEvsShareFilesTheStatementItsKindTakes(t *testing.T) {
	repoId, member := evsTestId("repo"), evsTestId("member")
	const reader, writer = protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER
	grant := func(role protocol.RepoGrantRole) *protocol.RepoGrant {
		return &protocol.RepoGrant{RepoId: repoId.Bytes(), Subject: member.Bytes(), Role: role}
	}
	granted := func(role protocol.RepoGrantRole) []*protocol.AclRepoGrantRow {
		return []*protocol.AclRepoGrantRow{{Subject: member.Bytes(), Role: role}}
	}
	const general, vault = protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT
	cases := []struct {
		name    string
		row     *protocol.AclRepo
		role    protocol.RepoGrantRole
		filed   []bridge.SignedType
		body    proto.Message
		refusal error
	}{
		{name: "a reader", row: &protocol.AclRepo{Kind: general}, role: reader, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_GRANT}, body: grant(reader)},
		{name: "a writer", row: &protocol.AclRepo{Kind: general}, role: writer, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_GRANT}, body: grant(writer)},
		{name: "a reader made a writer", row: &protocol.AclRepo{Kind: general, Grants: granted(reader)}, role: writer, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_GRANT}, body: grant(writer)},
		{name: "a writer shared with again", row: &protocol.AclRepo{Kind: general, Grants: granted(writer)}, role: reader},
		{name: "an owner's repo", row: &protocol.AclRepo{Kind: vault}, role: reader, filed: []bridge.SignedType{bridge.SignedType_SIGNED_EVS_SHARE}, body: &protocol.EvsShare{RepoId: repoId.Bytes(), Subject: member.Bytes()}},
		{name: "an owner's repo to write", row: &protocol.AclRepo{Kind: vault}, role: writer, refusal: ErrEvsShareReadOnly},
		{name: "a repo the log does not name", role: reader, refusal: ErrEvsNoConfig},
	}
	for _, c := range cases {
		sent := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { sent += 1 }), newEvsTestStore(t))
		test.client.args.Config = func() GkmAuthView { return &evsTestRepoView{row: c.row} }
		err := test.client.Repo(repoId).Share(context.Background(), member, c.role)
		if !errors.Is(err, c.refusal) || !slices.Equal(test.poster.filed, c.filed) || sent != 0 {
			t.Errorf("%s: %v, filed %v, sent %d", c.name, err, test.poster.filed, sent)
			continue
		}
		if c.body != nil && !proto.Equal(test.poster.bodies[0], c.body) {
			t.Errorf("%s: filed %v, want %v", c.name, test.poster.bodies[0], c.body)
		}
	}
	unwired := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
	unwired.client.args.FileStatement = nil
	if err := unwired.client.Repo(repoId).Share(context.Background(), member, reader); !errors.Is(err, ErrEvsNoStatementPoster) {
		t.Errorf("with no poster: %v", err)
	}
}
