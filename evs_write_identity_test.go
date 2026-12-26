//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An empty Git update asks for the ref's verified head only.
type evsTestEmptyGitBlobs struct{}

func (self evsTestEmptyGitBlobs) CopyBlob(context.Context, EvsGitOid, io.Writer) (int64, error) {
	return 0, errors.New("an empty Git update has no blob to copy")
}

// A live member replica can withdraw its identity during a verified read.
// Both planners must stop cleanly without adopting a newer client generation.
func TestEvsWritePlannersRequireSameIdentityAfterRead(t *testing.T) {
	planners := []struct {
		name string
		plan func(context.Context, *evsTestWriter) (*EvsWritePlan, error)
	}{
		{name: "file", plan: func(ctx context.Context, writer *evsTestWriter) (*EvsWritePlan, error) {
			writer.server.know("note.txt")
			return writer.repo.PlanWrite(ctx, &EvsPlanArgs{
				RefName: EvsMainRefName, RefId: writer.world.refId, Generation: 1,
				Writes: []*EvsPathWrite{{Path: "note.txt", Content: strings.NewReader("ordinary notice")}},
			})
		}},
		{name: "git", plan: func(ctx context.Context, writer *evsTestWriter) (*EvsWritePlan, error) {
			writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
			return writer.repo.PlanGitUpdate(ctx, &EvsGitPlanArgs{
				RefName: EvsMainRefName, RefId: writer.world.refId, Generation: 1,
				Update: &protocol.EvsGitUpdate{Shape: protocol.EvsGitShape_EVS_GIT_UPDATE, NewTip: evsTestBytes("empty tree commit", len(EvsGitOid{}))},
				Blobs:  evsTestEmptyGitBlobs{},
			})
		}},
	}
	for _, planner := range planners {
		func(t *testing.T) {
			for _, state := range []struct {
				name string
				want error
			}{
				{name: "unchanged", want: nil},
				{name: "withdrawn", want: ErrSidecarNoIdentity},
				{name: "rebound", want: ErrEvsWriteInvalid},
			} {
				func(t *testing.T) {
					writer := newEvsTestWriter(t)
					client := writer.test.client
					original := client.args.Identity()
					active := original
					client.args.Identity = func() *SidecarIdentity { return active }
					inner := client.http.transport
					read := false
					client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
						response, err := inner.RoundTrip(request)
						if !read && err == nil && response.StatusCode == http.StatusOK && strings.HasSuffix(request.URL.Path, "/read") {
							read = true
							switch state.name {
							case "withdrawn":
								active = nil
							case "rebound":
								active = original.clone()
								active.ClientId = evsTestId("new client")
								active.Generation++
							}
						}
						return response, err
					})
					plan, err := planner.plan(t.Context(), writer)
					if plan != nil {
						defer plan.closeContents()
					}
					if !read || !errors.Is(err, state.want) || (plan == nil) != (state.want != nil) {
						t.Fatalf("verified read=%t and plan=%t, got %v, want %v", read, plan != nil, err, state.want)
					}
					if len(writer.server.uploads) != 0 || len(writer.server.postedStatements) != 0 {
						t.Fatal("planning sent a write")
					}
				}(t)
			}
		}(t)
	}
}

// Losing the replica's identity also closes the owner-bound read gate. A
// present reader still has to deposit its receipt before opening content.
func TestEvsOwnerBoundReadGateStopsWithoutIdentity(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	active := client.args.Identity()
	client.args.Identity = func() *SidecarIdentity { return active }
	preDecrypt := func() error {
		return client.preDecrypt(t.Context(), writer.world.repoId, writer.world.refId, [][]byte{evsTestBytes("receipt segment", 32)})
	}
	if err := preDecrypt(); err != nil {
		t.Fatalf("the owner could not read: %v", err)
	}
	active = nil
	if err := preDecrypt(); !errors.Is(err, ErrEvsReceiptGate) || !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("the default receipt gate with no live identity: %v", err)
	}
	deposits := 0
	client.SetReceiptDepositor(func(context.Context, Id, Id, [][]byte) error {
		deposits++
		return nil
	})
	if err := preDecrypt(); !errors.Is(err, ErrEvsReceiptGate) || !errors.Is(err, ErrSidecarNoIdentity) || deposits != 0 {
		t.Fatalf("the configured receipt gate with no live identity returned %v after %d deposits", err, deposits)
	}
	active = &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("authorized vault reader")}
	writer.world.config.readers = append(writer.world.config.readers, active.SidecarId)
	if err := preDecrypt(); err != nil || deposits != 1 {
		t.Fatalf("the reader's receipt check returned %v after %d deposits", err, deposits)
	}
}

// The original writer can disappear after a plan and its seal are complete.
func TestEvsPushStopsWhenPlannedWriterIsGone(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	plan := writer.plan(t, false, &EvsPathWrite{Path: "notice.txt", Content: strings.NewReader("normal notice bytes")})
	defer plan.closeContents()
	key, err := writer.gkm.EnsureWritable(t.Context(), writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := client.sealWrite(t.Context(), plan, key)
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.Close()
	client.args.Identity = func() *SidecarIdentity { return nil }
	attempt, err := writer.repo.buildPush(t.Context(), sealed, NewEvsPushId())
	if attempt != nil {
		defer attempt.close()
	}
	if attempt != nil || !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("push build with no live identity returned an attempt=%t and %v", attempt != nil, err)
	}
}

// An operation whose writer changed must stop before uploading its content.
func TestEvsSendSealedStopsBeforeUploadWhenWriterChanged(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	plan := writer.plan(t, false, &EvsPathWrite{Path: "document.bin", Content: bytes.NewReader(evsTestContent("ordinary staged file", 40*1024))})
	defer plan.closeContents()
	key, err := writer.gkm.EnsureWritable(t.Context(), writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := client.sealWrite(t.Context(), plan, key)
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.Close()
	if len(sealed.Segments) == 0 {
		t.Fatal("the planned content has no segment to upload")
	}
	changed := client.args.Identity().clone()
	changed.ClientId = evsTestId("replacement generation")
	changed.Generation++
	client.args.Identity = func() *SidecarIdentity { return changed }
	rebuilds := 0
	if _, reply, err := writer.repo.sendSealed(t.Context(), sealed, &rebuilds); reply != nil || !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatalf("send after rebinding returned a reply=%t and %v", reply != nil, err)
	}
	if len(writer.server.uploads) != 0 || len(writer.server.postedStatements) != 0 {
		t.Fatal("a write from a previous client generation sent an upload or push")
	}
}
