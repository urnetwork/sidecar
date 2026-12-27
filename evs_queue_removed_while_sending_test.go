//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A file and a deposit whose device is removed from the network as it sends them, which their caller waits on: half of the
// content is sent, and the removed device keeps nothing and says so, as it does of its next write (§11.11's queue row). It
// answered that the change waits for the holder.
func TestEvsQueueKeepsNothingARemovedDeviceWasSending(t *testing.T) {
	content := evsTestRemovedContent(256 * 1024)
	writes := []struct {
		name string
		send func(writer *evsQueueTestWriter) (*EvsQueued, error)
	}{
		{name: "a file", send: func(writer *evsQueueTestWriter) (*EvsQueued, error) {
			result, err := writer.writeWith(t, "notes/half.bin", content, nil)
			if result == nil {
				return nil, err
			}
			return result.Queued, err
		}},
		{name: "a deposit", send: func(writer *evsQueueTestWriter) (*EvsQueued, error) {
			result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(content), Size: int64(len(content))})
			if result == nil {
				return nil, err
			}
			return result.Queued, err
		}},
	}
	for _, write := range writes {
		// cut in the content's bytes, or as the finished push is dialed for
		for _, cutAt := range []string{"segment", "push"} {
			writer := newEvsQueueTestWriter(t)
			client := writer.test.client
			repoId := writer.world.repoId
			key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
				RepoId: repoId, GroupId: evsTestId("removed deposit group"), Generation: 1,
				Commitment: evsTestBytes("removed deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
				NotAfter: writer.test.clock.Now().Add(time.Hour),
			}}
			writer.commit(t, "notes/seed.txt", []byte("seed"))
			posted := writer.postedStatementCount()
			var removed atomic.Bool
			client.args.Out = removed.Load
			cut := false
			next := writer.holder.next
			writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if cutAt == "segment" && !evsTestSendsSegment(request) || cutAt == "push" && !strings.HasSuffix(request.URL.Path, "/push") {
					return next.RoundTrip(request)
				}
				cut = true
				if cutAt == "segment" {
					if _, err := io.CopyN(io.Discard, request.Body, request.ContentLength/2); err != nil {
						return nil, err
					}
				}
				request.Body.Close()
				writer.holder.goAway()
				removed.Store(true)
				return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
			})
			queued, err := write.send(writer)
			if !cut || queued != nil || !errors.Is(err, ErrSidecarServiceTokenNoClient) || errors.Is(err, ErrEvsHolderOffline) {
				t.Errorf("%s cut at the %s of a device removed as it sends (%t): %+v, %v", write.name, cutAt, cut, queued, err)
			}
			if waiting := client.QueueCount(); waiting != 0 || writer.postedStatementCount() != posted {
				t.Errorf("%s cut at the %s: %d changes wait, %d statements posted", write.name, cutAt, waiting, writer.postedStatementCount()-posted)
			}
			if queued, err := write.send(writer); queued != nil || !errors.Is(err, ErrSidecarServiceTokenNoClient) {
				t.Errorf("%s after the removal: %+v, %v", write.name, queued, err)
			}
		}
	}
}
