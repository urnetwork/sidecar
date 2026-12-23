//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The receiver's route (STORAGE-814.md T60) over mail_remote_test.go's pair: R answers a paired peer alone, the peer
// its judge finds among the island's paired devices. A peer of any other class, one the judge refuses, the holder's own
// in-process caller, a request no stream server marked, another method, an unknown call and a body out of shape are
// refused before any mail is read; and a device whose store holds no mail repos answers not_receiver, which the
// paired device reads as MAIL_ON_RECEIVER. An alias removal through R reads the record first and removes it only at
// the head the paired device's gate approved.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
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
	notReceiver := pair.paired.client.remoteHandler(func(ctx context.Context, peer *StoragePeer, call string) error { return nil }, nil)
	_, err = mailRemoteTestPost(ctx, notReceiver, pair.peer, MailRemoteCallList, request)
	if !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("a device holding no mail repos: %v", err)
	}
	// a nil judge refuses every call
	if _, err := mailRemoteTestPost(ctx, pair.receiver.client.remoteHandler(nil, nil), pair.peer, MailRemoteCallList, request); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a nil judge: %v", err)
	}
}

// E removes R's alias through R: the record read fresh from R first, E's gate approving the removal of that version,
// its action naming R's mailcfg repo, the record's path, alias and head as R's own removal's would, and R's gate asked
// nothing; E's gate reconciles the use through R's lookup as done; and a second removal finds no address, nothing
// reserved. A removal naming a head the record moved past, or another record, or none, removes nothing.
func TestMailRemoteDeletesAnAliasAtTheRecordsHead(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	if _, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pair.receiverAliases(), []string{"bo", "cy"}) {
		t.Fatalf("R's aliases %v", pair.receiverAliases())
	}

	recordRequest, err := mailRemoteJson(&mailRemoteAliasRecordRequest{LocalPart: "bo"})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallAliasRecord, recordRequest)
	if err != nil {
		t.Fatal(err)
	}
	record := &mailRemoteAliasRecord{}
	if err := mailRemoteReplyInto(reply, record); err != nil || !record.complete() || record.Alias != "bo" {
		t.Fatalf("R's record %+v: %v", record, err)
	}
	refused := func(name string, request *mailRemoteAliasDeleteRequest, want error) {
		t.Helper()
		body, err := mailRemoteJson(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallAliasDelete, body); !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	moved := *record
	moved.BaseVersion += 1
	refused("a removal at a head the record moved past", &mailRemoteAliasDeleteRequest{LocalPart: "bo", Record: &moved, EffectKey: []byte("a stale use")}, ErrSidecarEffectNotDone)
	other := *record
	other.Alias = "cy"
	refused("a removal naming another record", &mailRemoteAliasDeleteRequest{LocalPart: "bo", Record: &other, EffectKey: []byte("another use")}, ErrSidecarEffectNotDone)
	refused("a removal naming no record", &mailRemoteAliasDeleteRequest{LocalPart: "bo", EffectKey: []byte("a use of nothing")}, ErrMailClientInvalid)
	if !slices.Equal(pair.receiverAliases(), []string{"bo", "cy"}) {
		t.Fatalf("a refused removal removed: %v", pair.receiverAliases())
	}

	receiverActions, _ := pair.receiver.gate.counts()
	pairedActions, runs := pair.paired.gate.counts()
	if err := device.DeleteAlias(ctx, "bo", MailConfigActionArgs{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pair.receiverAliases(), []string{"cy"}) {
		t.Fatalf("R's aliases after E's removal %v", pair.receiverAliases())
	}
	receiverActionsAfter, _ := pair.receiver.gate.counts()
	pairedActionsAfter, runsAfter := pair.paired.gate.counts()
	if receiverActionsAfter != receiverActions || pairedActionsAfter != pairedActions+1 || runsAfter != runs+1 {
		t.Fatalf("the removal's approval: R's gate saw %d, E's %d and ran %d", receiverActionsAfter-receiverActions,
			pairedActionsAfter-pairedActions, runsAfter-runs)
	}
	removal := pair.paired.gate.actions[pairedActions]
	stored, err := ParseStoredCanonicalAction(removal.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pair.receiver.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	if removal.Kind != SidecarActionAliasDelete || !bytes.Equal(action.GetRepoId(), config.store.RepoId().Bytes()) ||
		action.GetPath() != record.Path || action.GetAlias() != "bo" || action.GetBaseVersion() != record.BaseVersion {
		t.Fatalf("E's removal names %+v, R's record %+v", action, record)
	}

	// E's gate reconciles the use through R's mailcfg
	pair.paired.gate.stateLock.Lock()
	lookup := pair.paired.gate.lookups[SidecarActionAliasDelete]
	pair.paired.gate.stateLock.Unlock()
	if lookup == nil {
		t.Fatal("E's gate holds no removal lookup")
	}
	outcome, err := lookup(ctx, removal.Canonical, mailConfigTestEffectKey(removal.Canonical))
	if err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the removal's lookup %+v: %v", outcome, err)
	}

	// R holds no such address now: a second removal reserves nothing on E
	if err := device.DeleteAlias(ctx, "bo", MailConfigActionArgs{}); !errors.Is(err, ErrMailConfigAddressAbsent) {
		t.Fatalf("a second removal: %v", err)
	}
	if again, _ := pair.paired.gate.counts(); again != pairedActionsAfter {
		t.Fatalf("a second removal reserved %d uses", again-pairedActionsAfter)
	}
}
