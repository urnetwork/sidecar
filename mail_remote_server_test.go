//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The receiver's route (STORAGE-814.md T60) over mail_remote_test.go's pair: R answers a paired peer alone, the peer
// its judge finds among the island's paired devices. A peer of any other class, one the judge refuses, the holder's own
// in-process caller, a request no stream server marked, another method, an unknown call and a body out of shape are
// refused before any mail is read; and a device whose store holds no mail repos answers not_receiver, which the
// paired device reads as MAIL_ON_RECEIVER.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every refusal of the route, each answered before a call reaches the mail client.
func TestMailRemoteRefusesAnUnpairedPeer(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	request, err := mailRemoteJson(mailRemoteListRequestOf("", nil))
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallList, request); err != nil {
		t.Fatalf("the paired peer: %v", err)
	} else {
		reply.Close()
	}
	refused := func(name string, peer *StoragePeer) {
		t.Helper()
		if _, err := mailRemoteTestPost(ctx, pair.handler, peer, MailRemoteCallList, request); !errors.Is(err, ErrMailRemoteRefused) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, class := range []StoragePeerClass{StoragePeerAdmitted, StoragePeerUnadmitted, StoragePeerMemberDevice} {
		peer := *pair.peer
		peer.Class = class
		refused("a "+class.String()+" peer", &peer)
	}
	stranger := *pair.peer
	stranger.SidecarId = NewId()
	refused("a paired peer the judge does not find", &stranger)
	inProcess := *pair.peer
	inProcess.InProcess = true
	refused("the holder's own sidecar", &inProcess)
	keyless := *pair.peer
	keyless.IdentityPublicKey = nil
	refused("a peer no Hello bound", &keyless)
	refused("a request no stream server marked", nil)

	get := httptest.NewRequestWithContext(WithStoragePeer(ctx, pair.peer), http.MethodGet, StorageServiceUrl+MailRemoteRoutePrefix+MailRemoteCallList, nil)
	recorder := httptest.NewRecorder()
	pair.handler.ServeHTTP(recorder, get)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("a GET answered %d", recorder.Code)
	}
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, "erase", request); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an unknown call: %v", err)
	}
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallList, []byte(`{"folder":0,"extra":1}`)); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("a body naming a field the call does not take: %v", err)
	}
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallList, []byte(strings.Repeat(" ", DefaultMailRemoteSettings().RequestMaxByteCount+1))); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("a body past its bound: %v", err)
	}
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallAliasCreate, []byte(`{"local_part":"cy","effect_key":""}`)); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an act with no effect key: %v", err)
	}
	if lookups := pair.receiverAliases(); len(lookups) != 1 {
		t.Fatalf("a refused act wrote: %v", lookups)
	}

	// E's own store holds no mail repos: as a receiver it answers not_receiver
	notReceiver := pair.paired.client.remoteHandler(func(ctx context.Context, peer *StoragePeer, call string) error { return nil })
	_, err = mailRemoteTestPost(ctx, notReceiver, pair.peer, MailRemoteCallList, request)
	if !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("a device holding no mail repos: %v", err)
	}
	// a nil judge refuses every call
	if _, err := mailRemoteTestPost(ctx, pair.receiver.client.remoteHandler(nil), pair.peer, MailRemoteCallList, request); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a nil judge: %v", err)
	}
}
