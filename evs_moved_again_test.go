package sidecar

// A merged ref's EvsMoved signed again by another repo admin's device (evs_moved_again.go). Synthetic values only.

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device that moved a repo in is gone, and another repo admin's device signs its boundary again. What it files carries
// the ref's proof too, so the history still counts once a base folded that pin as well, when only the log's merge entry
// says what the move brought.
func TestEvsMovedSignedAgainKeepsItsRefsProof(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	admin, giver := evsMovedTestAdmin(world), newEvsTestSigner("the removed device")
	refIds := []Id{world.refId, evsTestId("another ref of the repo")}
	slices.SortFunc(refIds, Id.Cmp)
	refs := NewEvsMovedRefs(world.repoId)
	for _, refId := range refIds {
		refs.Add(refId, 1, world.commits[0].chain)
	}
	args := evsMovedTestArgs(world, 1, world.commits[0].chain)
	args.Auth = &bridge.AuthPin{Version: 7, Chain: evsTestBytes("auth chain", 32)}
	args.RefsProof, _ = refs.Proof(world.refId)
	first, err := SignEvsMoved(giver.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	world.config.rows[giver.sidecarId] = &bridge.SidecarRow{SidecarId: giver.sidecarId.Bytes(), RevokedAt: 9}
	state := &evsMovedEntryConfig{
		evsTestConfig: world.config,
		at:            func(*bridge.AuthPin) (GkmAuthView, error) { return nil, ErrGkmAuthNotRetained },
		entry: &ConfigHostedMerge{
			SourceGenesisSha256: [32]byte(args.SourceGenesisSha256), SidecarId: giver.sidecarId, MigrationId: args.MigrationId, At: 3,
			Repos: []ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: refs.Digest()}},
		},
	}

	serving := &evsMovedTestServing{world: world}
	serving.serve(first)
	filed := [][]byte{}
	device := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/migrate") {
			serving.ServeHTTP(writer, request)
			return
		}
		migrate := &protocol.EvsMigrateRequest{}
		if body, err := io.ReadAll(request.Body); err != nil || proto.Unmarshal(body, migrate) != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		filed = append(filed, migrate.GetMoved())
		serving.serve(migrate.GetMoved())
		reply, _ := proto.Marshal(&protocol.EvsPushReply{Version: args.Version})
		writer.Write(reply)
	}), newEvsTestStore(t))
	device.client.args.Config = func() GkmAuthView { return state }
	device.client.args.Sign = admin.sign
	_, held, err := parseEvsMoved(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.client.Repo(world.repoId).signMovedAgain(t.Context(), state.Pin(), held); err != nil {
		t.Fatal(err)
	}
	if len(filed) != 1 {
		t.Fatalf("%d boundaries filed", len(filed))
	}
	again, err := VerifyEvsMoved(state, filed[0], world.repoId, world.refId)
	if err != nil {
		t.Fatalf("the boundary signed again, once nobody retains its pin: %v", err)
	}
	if again.SignerId != admin.sidecarId || again.Version != args.Version || again.Chain != args.Chain || !proto.Equal(again.RefsProof, args.RefsProof) {
		t.Fatalf("the boundary signed again: %+v", again)
	}
}
