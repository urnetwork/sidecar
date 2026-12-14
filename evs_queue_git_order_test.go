//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Both publishers share the same authenticated store. Stop after each successful POST, reopen the client and
// mount, and check the Git tip at the holder before allowing another change through.
func TestEvsQueueOrdersGitFileGitDepositAcrossRestart(t *testing.T) {
	for _, first := range []string{"delivery", "mount"} {
		t.Run(first, func(t *testing.T) {
			ctx := t.Context()
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
				holderId: evsTestId("ordered holder"), genesis: [32]byte{1},
			}}
			writer.hold(t)
			repoId := writer.world.repoId
			fileRef := []byte("files")
			files := writer.world.otherRef(fileRef)
			files.mode = protocol.EvsRefMode_EVS_REF_FILE
			key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
				RepoId: repoId, GroupId: evsTestId("ordered group"), Generation: 1,
				Commitment: evsTestBytes("ordered commitment", 32), PublicKey: key.PublicKey().Bytes(),
				NotAfter: writer.test.clock.Now().Add(time.Hour),
			}}
			signer := writer.world.signer.sidecarId
			depositRef := EvsDepositRefId(repoId, signer)
			var refs, pushes []Id
			writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
					writer.server.ServeHTTP(response, request)
					return
				}
				data, err := io.ReadAll(request.Body)
				message := &protocol.EvsPushRequest{}
				if err != nil || proto.Unmarshal(data, message) != nil {
					t.Fatalf("read push: %v", err)
				}
				statement, err := ParseEvsStatement(message.GetStatement())
				if errors.Is(err, ErrEvsFormatUnsupported) {
					statement, err = ParseEvsStatementFormat2(message.GetStatement())
				}
				if err != nil {
					t.Fatal(err)
				}
				ref := Id(statement.Push.GetRefId())
				refs = append(refs, ref)
				pushes = append(pushes, Id(statement.Push.GetPushId()))
				if ref != depositRef {
					request.Body = io.NopCloser(bytes.NewReader(data))
					writer.server.ServeHTTP(response, request)
					return
				}
				if statement.Push.GetRefKind() != uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT) ||
					!bytes.Equal(statement.Push.GetSignerSidecarId(), signer[:]) {
					t.Fatal("invalid deposit")
				}
				if err := statement.Verify(writer.world.config.IdentityKey(signer)); err != nil {
					t.Fatal(err)
				}
				reply, err := proto.Marshal(&protocol.EvsPushReply{Version: 1, DepositHead: &protocol.EvsDepositHead{
					Version: 1, Chain: evsTestBytes("ordered head", 32),
				}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := response.Write(reply); err != nil {
					t.Fatal(err)
				}
			})}
			writer.holder.goAway()
			dir := receiver.clone()
			push := func(text string) EvsGitOid {
				t.Helper()
				tip := receiver.commit(dir, map[string]string{"edit.txt": text})
				if output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
					t.Fatal(output)
				}
				if !evsOidEqual(receiver.local("refs/heads/main"), &tip) {
					t.Fatal("accepted Git edit missing locally")
				}
				return tip
			}
			a := push("A")
			b, err := writer.writeWith(t, "entry.txt", []byte("B"), func(args *EvsWriteArgs) { args.RefName = fileRef })
			if err != nil || b == nil || b.Queued == nil {
				t.Fatalf("FILE admission: %+v, %v", b, err)
			}
			c := push("C")
			d, err := writer.repo.Deposit(ctx, &EvsDepositArgs{Body: strings.NewReader("D"), Size: 1})
			if err != nil || d == nil || d.Queued == nil || len(refs) != 0 {
				t.Fatalf("deposit admission: %+v, %v, posts %v", d, err, refs)
			}
			gitRef := publisher.ref("main").refId
			order := []Id{gitRef, files.refId, gitRef, depositRef}
			state := filepath.Dir(filepath.Dir(filepath.Dir(receiver.mounts.GitTree())))
			for step := 1; step <= len(order); step++ {
				writer.restart(t)
				client := writer.test.client
				mounts, err := NewEvsMounts(client, state, evsTestGitRunner(t))
				if err != nil {
					t.Fatal(err)
				}
				if err := mounts.Load(ctx); err != nil {
					t.Fatal(err)
				}
				mount, ok := mounts.Get(repoId)
				if !ok || mount.BareDir != receiver.mount.BareDir {
					t.Fatal("missing Git mount after restart")
				}
				if err := mount.receiver.Start(ctx); err != nil {
					t.Fatal(err)
				}
				client.args.QueueFirst = func(context.Context) error {
					if len(refs) >= step {
						return ErrSidecarActPending
					}
					return nil
				}
				writer.holder.comeBack()
				if step == 1 && first == "mount" {
					if err := mount.receiver.publishQueued(ctx, gitRef); err != nil {
						t.Fatal(err)
					}
				}
				err = client.DeliverQueue(ctx)
				if step < len(order) && !errors.Is(err, ErrSidecarActPending) || step == len(order) && err != nil {
					t.Fatalf("delivery %d: %v, posts %v", step, err, refs)
				}
				if !slices.Equal(refs, order[:step]) {
					t.Fatalf("delivery %d posted refs %v, want %v", step, refs, order[:step])
				}
				wantTip, wantVersion := &a, uint64(1)
				if step >= 3 {
					wantTip, wantVersion = &c, 2
				}
				device := newEvsTestDevice(t, publisher, "checking device")
				device.replay("main")
				if got := device.local("refs/heads/main"); !evsOidEqual(got, wantTip) || receiver.headVersion("main") != wantVersion {
					t.Fatalf("delivery %d published Git tip %v, want %v at version %d", step, got, wantTip, wantVersion)
				}
				status, err := client.QueueStatus()
				if err != nil || status.Count != len(order)-step {
					t.Fatalf("after delivery %d: %+v, %v", step, status, err)
				}
				if !evsOidEqual(receiver.local("refs/heads/main"), &c) {
					t.Fatalf("delivery %d changed the later local edit", step)
				}
			}
			if pushes[1] != *writer.requireCommitted(t, b.Queued.QueueId).PushId ||
				pushes[3] != *writer.requireCommitted(t, d.Queued.QueueId).PushId || pushes[0] == pushes[2] {
				t.Fatalf("wrong durable outcomes: %v", pushes)
			}
		})
	}
}
