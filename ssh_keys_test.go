//go:build !ios_extension && !sidecar_http

// SSH device keys in an in-memory keychain, and their standing through a synthetic signed config log.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The default component settings name the design's session and output limits.
func TestSshSettingsDefaults(t *testing.T) {
	settings := DefaultSidecarSettings().Ssh
	if settings == nil || settings.ClientSessionMaxCount != 16 || settings.EnclaveSessionMaxCount != 64 ||
		settings.SessionIdleTimeout != 12*time.Hour || settings.ExecStreamMaxByteCount != 256*1024 ||
		settings.ConnectionCommandMaxCount != 256 || settings.ConnectionKeepTimeout != 90*time.Second || settings.ConnectionJoinTimeout != 10*time.Minute ||
		settings.ConnectionChannelTimeout != 5*time.Second || settings.CheckPeriod != 12*time.Hour || settings.ExecTimeout <= 0 || settings.EvidenceTimeout <= 0 ||
		settings.AgentSocketPath != ".local/state/ur/ssh-agent.sock" {
		t.Fatalf("SSH defaults: %+v", settings)
	}
}

// Reopening or renewing the client keeps the key, and a signing handle ends with its enrollment.
func TestSshKeyMadeOnceAndKept(t *testing.T) {
	instance, enrollment := newTestSshLocalEnrollment(t)
	networkId := enrollment.binding.NetworkId
	device := newTestSshEnrolledSidecar(t, instance, networkId)
	keys := testSshComponent(t, device)
	first, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	original := first.PublicKey()
	if original == nil || original.Type() != ssh.KeyAlgoED25519 {
		t.Fatal("the issued signing handle has no Ed25519 public key")
	}
	originalBytes := original.Marshal()
	device.Close()
	instance.Lock()
	closedPublic := first.PublicKey()
	if closedPublic == nil || !bytes.Equal(closedPublic.Marshal(), originalBytes) {
		t.Fatal("the closed handle lost its public key")
	}
	message := []byte("a synthetic SSH signature check")
	if signature, err := first.Sign(nil, message); signature != nil || !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a handle used after close gave %v", err)
	}
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	reopened := newTestSshEnrolledSidecar(t, instance, networkId)
	reopenedKeys := testSshComponent(t, reopened)
	second, err := reopenedKeys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if public := second.PublicKey(); public == nil || !bytes.Equal(public.Marshal(), originalBytes) {
		t.Fatal("the public key changed when the component reopened")
	}
	signature, err := second.Sign(nil, message)
	if err != nil || signature == nil || closedPublic.Verify(message, signature) != nil {
		t.Fatalf("the kept key could not sign: %v", err)
	}
	nextKeys, err := enrollment.keys.withNewClientKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer nextKeys.erase()
	replacement := *enrollment.binding
	replacement.ClientId = NewId()
	replacement.Generation++
	replacement.IssuedAt = reopened.clock.Now()
	testPersistSshEnrollment(t, enrollment.secrets, nextKeys, &replacement)
	if err := reopened.adoptIdentity(enrollment.secrets); err != nil {
		t.Fatal(err)
	}
	reopened.publishPausedEnrollment(replacement.Generation)
	if signer, err := reopenedKeys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("a signer issued before the network record committed: %v", err)
	}
	record, ok := reopened.networkRecordOf(networkId)
	if !ok {
		t.Fatal("the fixture's network record is absent")
	}
	record.ClientId, record.Generation = replacement.ClientId, replacement.Generation
	if err := instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	if signature, err := second.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an old generation's signing handle gave %v", err)
	}
	if public := second.PublicKey(); public == nil || !bytes.Equal(public.Marshal(), originalBytes) {
		t.Fatal("a retired generation's handle lost its public key")
	}
	third, err := reopenedKeys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if public := third.PublicKey(); public == nil || !bytes.Equal(public.Marshal(), originalBytes) {
		t.Fatal("renewal did not keep the device's SSH key")
	}
}

// A loaded identity does not authorize creation or signing without its live lifecycle and matching committed token.
func TestSshKeyRequiresCommittedEnrollment(t *testing.T) {
	instance, enrollment := newTestSshLocalEnrollment(t)
	networkId, clientId := enrollment.binding.NetworkId, enrollment.binding.ClientId
	device := newTestSshEnrolledSidecar(t, instance, networkId)
	keys := testSshComponent(t, device)
	for _, token := range []string{
		testSshTokenOf(networkId, testConfigId("ssh unrelated client"), device.clock.Now(), time.Hour),
		testSshTokenOf(testConfigId("ssh unrelated network"), clientId, device.clock.Now(), time.Hour),
		testSshTokenOf(networkId, clientId, device.clock.Now(), -time.Hour),
	} {
		if err := persistSidecarByJwt(enrollment.secrets, token); err != nil {
			t.Fatal(err)
		}
		if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
			t.Fatalf("an invalid client token admitted a signer: %v", err)
		}
	}
	if err := enrollment.secrets.Delete(sidecarByJwtRecordName); err != nil {
		t.Fatal(err)
	}
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("a missing client token admitted a signer: %v", err)
	}
	if err := persistSidecarByJwt(enrollment.secrets, enrollment.token); err != nil {
		t.Fatal(err)
	}
	record, err := enrollment.secrets.Get(sidecarIdentityRecordName)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(record)
	corrupt := bytes.Clone(record)
	defer clear(corrupt)
	corrupt[len(corrupt)-1] ^= 1
	if err := enrollment.secrets.Put(sidecarIdentityRecordName, corrupt); err != nil {
		t.Fatal(err)
	}
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("a binding with a corrupted signature admitted a signer: %v", err)
	}
	if names, err := enrollment.secrets.List("ssh/client/"); err != nil || len(names) != 0 {
		t.Fatalf("an incomplete enrollment created an SSH key: %v", err)
	}
	if err := enrollment.secrets.Put(sidecarIdentityRecordName, record); err != nil {
		t.Fatal(err)
	}
	signer, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if err := persistSidecarByJwt(enrollment.secrets, testSshTokenOf(networkId, clientId, device.clock.Now(), 2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	message := []byte("synthetic SSH signature after a token refresh")
	if signature, err := signer.Sign(nil, message); err != nil || signer.PublicKey().Verify(message, signature) != nil {
		t.Fatalf("a token refresh for the same client ended its signing handle: %v", err)
	}
	device.generationRefused(device.Identity().Generation)
	if signature, err := signer.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an ended generation signed before the state changed: %v", err)
	}
	if !device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled, reason: SidecarReasonRefused, generation: device.Identity().Generation}) {
		t.Fatal("cannot suspend the fixture's credential")
	}
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an unenrolled cached identity admitted a signer: %v", err)
	}
	if signature, err := signer.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("the old handle signed after the credential ended: %v", err)
	}
}

// A retained signing handle cannot sign across a lock and unlock, even for the same persisted client.
func TestSshKeySigningHandleEndsAtKeychainLock(t *testing.T) {
	instance, enrollment := newTestSshLocalEnrollment(t)
	device := newTestSshEnrolledSidecar(t, instance, enrollment.binding.NetworkId)
	keys := testSshComponent(t, device)
	signer, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	instance.Lock()
	message := []byte("synthetic SSH signature after keychain reopen")
	if signature, err := signer.Sign(nil, message); signature != nil || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("an issued handle accessed the locked keychain: %v", err)
	}
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if signature, err := signer.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an issued handle crossed an ended keychain opening: %v", err)
	}
	current, err := keys.Signer()
	if err != nil || !bytes.Equal(signer.PublicKey().Marshal(), current.PublicKey().Marshal()) {
		t.Fatalf("an unlocked keychain did not reopen the original SSH key: %v", err)
	}
}

// A malformed keychain value is a failed read and does not authorize a replacement.
func TestSshKeyDoesNotOverwriteCorruptRecord(t *testing.T) {
	instance, enrollment := newTestSshLocalEnrollment(t)
	device := newTestSshEnrolledSidecar(t, instance, enrollment.binding.NetworkId)
	identity := device.Identity()
	name := "ssh/client/" + identity.SidecarId.String()
	corrupt := []byte{1, 2, 3}
	if err := enrollment.secrets.Put(name, corrupt); err != nil {
		t.Fatal(err)
	}
	keys := testSshComponent(t, device)
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a malformed key record gave %v", err)
	}
	if current, err := enrollment.secrets.Get(name); err != nil || !bytes.Equal(current, corrupt) {
		t.Fatalf("a malformed key record was changed: %v", err)
	}
}

// A confirmed registration verifies as the sidecar's own statement. The verified row answers a repeat.
func TestSshKeyRegisteredOnce(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		if err := keys.Register(t.Context(), origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("unconfirmed origin %v gave %v", origin, err)
		}
	}
	if names, err := device.coreSecrets.List("ssh/client/"); err != nil || len(names) != 0 || len(transport.posts) != 0 {
		t.Fatalf("an unconfirmed request changed local or signed state: %v", err)
	}
	token := device.sidecarApi.currentByJwt()
	device.sidecarApi.SetByJwt(testSshTokenOf(net.networkId, testConfigId("different installed client"), device.clock.Now(), time.Hour))
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); !errors.Is(err, ErrSshDeviceKeyRefused) || len(transport.posts) != 0 {
		t.Fatalf("a credential for another client did not stop a registration: %v, %d posts", err, len(transport.posts))
	}
	device.sidecarApi.SetByJwt(token)
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.posts) != 1 {
		t.Fatalf("a first registration sent %d statements", len(transport.posts))
	}
	registered := newTestSshRegisteredKey(t, transport.posts[0])
	key := client.State().RegisteredKey(registered.GetKeyId())
	if !bytes.Equal(key.GetSigner(), net.sponsorDevice.sidecarId.Bytes()) ||
		!bytes.Equal(key.GetMemberId(), net.member.Bytes()) || key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH ||
		key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
		bytes.Equal(key.GetPublicKey(), device.Identity().IdentityPublicKey) {
		t.Fatal("the verified config did not keep the separate SSH key for this member and sidecar")
	}
	if err := testSshComponent(t, device).Register(t.Context(), SidecarActConfirmed, nil); err != nil || len(transport.posts) != 1 {
		t.Fatalf("an already verified registration filed again: %v, %d posts", err, len(transport.posts))
	}
}

// A registration awaiting a reply leaves the same enrolled key usable by local signers.
func TestSshKeySigningDuringRegistration(t *testing.T) {
	device, _, _, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	existing, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reachedReply := make(chan struct{})
	releaseReply := make(chan struct{})
	transport.beforeReply = func(ctx context.Context) error {
		close(reachedReply)
		select {
		case <-releaseReply:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	registered := make(chan error, 1)
	go func() {
		registered <- keys.Register(ctx, SidecarActConfirmed, nil)
	}()
	select {
	case <-reachedReply:
	case err := <-registered:
		t.Fatalf("registration exited before the reply barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	signed := make(chan error, 1)
	go func() {
		current, err := keys.Signer()
		if err != nil {
			signed <- err
			return
		}
		message := []byte("synthetic SSH signature while registration awaits its reply")
		for _, signer := range []ssh.Signer{existing, current} {
			signature, err := signer.Sign(nil, message)
			if err != nil {
				signed <- err
				return
			}
			if err := existing.PublicKey().Verify(message, signature); err != nil {
				signed <- err
				return
			}
		}
		signed <- nil
	}()
	select {
	case err := <-signed:
		if err != nil {
			t.Fatalf("signing while the reply was held: %v", err)
		}
	case err := <-registered:
		t.Fatalf("registration exited before local signing: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(releaseReply)
	select {
	case err := <-registered:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	device.enrollLock.Lock()
	defer device.enrollLock.Unlock()
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an unrelated enrollment holder admitted a signer: %v", err)
	}
	message := []byte("synthetic SSH signature during enrollment")
	if signature, err := existing.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an unrelated enrollment holder admitted a signature: %v", err)
	}
}

// DUE-21 and DUE-24. A check of a member's scope holds the enrollment for a moment, and a link that opens meanwhile
// reads and uses its key once the check is done. The use counts as a check too, so a run that reads its instructions
// during it waits and is not refused.
func TestSshKeySigningWaitsOutACheck(t *testing.T) {
	device, _, _, _ := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	signer, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	for name, use := range map[string]func() error{
		"the signer":  func() error { _, err := keys.Signer(); return err },
		"a signature": func() error { _, err := signer.Sign(nil, []byte("synthetic SSH signature during a check")); return err },
	} {
		device.enrollLock.Lock()
		used := make(chan error, 1)
		go func() { used <- use() }()
		// The use holds the checks' own lock while it waits for this one.
		for device.enrollCheckLock.TryLock() {
			device.enrollCheckLock.Unlock()
			select {
			case err := <-used:
				device.enrollLock.Unlock()
				t.Fatalf("%s did not wait for the check: %v", name, err)
			default:
				runtime.Gosched()
			}
		}
		device.enrollLock.Unlock()
		if err := <-used; err != nil {
			t.Fatalf("%s after the check: %v", name, err)
		}
	}
}

// A reply lost after the server applied the signed registration leaves the exact bytes for a retry. The local
// follower starts behind the committed entry, so it cannot satisfy that retry by reading the local row.
func TestSshKeyRegistrationRetriesExactPendingBytes(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	transport.loseReply = true
	keys := testSshComponent(t, device)
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the lost reply gave %v", err)
	}
	if len(transport.posts) != 1 {
		t.Fatalf("the first call made %d posts", len(transport.posts))
	}
	keyId := newTestSshRegisteredKey(t, transport.posts[0]).GetKeyId()
	beforeRetry := net.log.Pin()
	if net.log.State().RegisteredKey(keyId) == nil || client.State().RegisteredKey(keyId) != nil {
		t.Fatal("the signed row must be committed at the server and absent from the local follower before retry")
	}
	device.Close()
	device.instance.Lock()
	if err := device.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	reopened := newTestSshRegistrationSidecar(t, device.instance, client, transport)
	if err := testSshComponent(t, reopened).Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.posts) != 2 || !bytes.Equal(transport.posts[0], transport.posts[1]) {
		t.Fatalf("the retry signed different bytes or made the wrong number of posts: %d", len(transport.posts))
	}
	if !proto.Equal(net.log.Pin(), beforeRetry) || client.State().RegisteredKey(keyId) == nil {
		t.Fatal("retry did not confirm the original entry at the local follower")
	}
	if pending, err := reopened.pendingStatements(); err != nil || len(pending) != 0 {
		t.Fatalf("the applied statement remains pending: %v", err)
	}
}

// A locally registered ID cannot report success while the registry sees the public key under two live owners.
func TestSshKeyRegistrationRejectsAmbiguousOwners(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.posts) != 1 {
		t.Fatalf("the first call made %d posts", len(transport.posts))
	}
	first := newTestSshRegisteredKey(t, transport.posts[0])
	other, otherDevice := net.consentedMember("second SSH key owner")
	secondKeyId := testConfigId("second owner of the same public key")
	testFileSshKey(net, otherDevice, secondKeyId, first.GetPublicKey())
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	second := client.State().RegisteredKey(secondKeyId.Bytes())
	if got := second.GetMemberId(); !bytes.Equal(got, other.Bytes()) ||
		!bytes.Equal(second.GetSigner(), otherDevice.sidecarId.Bytes()) {
		t.Fatal("the other signed registration did not apply")
	}
	public, err := ssh.NewPublicKey(ed25519.PublicKey(first.GetPublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	requireTestSshUnknownKey(t, NewSshKeyRegistry(client), public)
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); !errors.Is(err, ErrSshDeviceKeyRefused) || len(transport.posts) != 1 {
		t.Fatalf("an ambiguous key registration reported success or posted again: %v, %d posts", err, len(transport.posts))
	}
}

// The registry accepts an applied SSH-purpose key while its sidecar stands in the verified network.
func TestSshKeyRegistryLiveOnly(t *testing.T) {
	net := newTestEnclaveNet(t)
	client := newTestSshConfigClient(t, net)
	registry := NewSshKeyRegistry(client)
	keyId := testConfigId("ssh device registry key")
	public := testConfigDeviceKey("ssh client signer").Public().(ed25519.PublicKey)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	requireTestSshUnknownKey(t, registry, key)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{
		Header: net.header(), MemberId: net.member.Bytes(), KeyId: testConfigId("unrelated sshsig").Bytes(),
		Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: public,
		Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, NotAfter: net.timeMs + time.Hour.Milliseconds(),
	})
	requireTestSshUnknownKey(t, registry, key)
	testFileSshKey(net, net.sponsorDevice, keyId, public)
	if owner, ok := registry.Sidecar(key); !ok || owner != net.sponsorDevice.sidecarId {
		t.Fatalf("a live key resolved to %s, %t", owner, ok)
	}
	wrongNetwork := newTestSshConfigClient(t, net)
	wrongNetwork.args.NetworkId = testConfigId("another SSH network")
	requireTestSshUnknownKey(t, NewSshKeyRegistry(wrongNetwork), key)
	suspendId := aclTestSuspendId("ssh registry owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: net.sponsorDevice.sidecarId.Bytes(), SuspendId: suspendId,
	})
	requireTestSshUnknownKey(t, registry, key)
}

// A key row can stop being usable by revocation or by its own deadline.
func TestSshKeyRegistryHonorsKeyRevocationAndExpiry(t *testing.T) {
	net := newTestEnclaveNet(t)
	client := newTestSshConfigClient(t, net)
	registry := NewSshKeyRegistry(client)
	for _, name := range []string{"revoked", "expired"} {
		keyId := testConfigId("ssh registry " + name)
		public := testConfigDeviceKey("ssh client " + name).Public().(ed25519.PublicKey)
		key, err := ssh.NewPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		testFileSshKey(net, net.sponsorDevice, keyId, public)
		if _, ok := registry.Sidecar(key); !ok {
			t.Fatalf("%s key did not start live", name)
		}
		if name == "revoked" {
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
				Header: net.header(), KeyId: keyId.Bytes(),
			})
		} else {
			client.clock.(*testConfigClock).Advance(2 * time.Hour)
		}
		requireTestSshUnknownKey(t, registry, key)
	}
}

// A compromised admission parks its descendants and makes their SSH keys unavailable.
func TestSshKeyRegistryRefusesParkedSidecar(t *testing.T) {
	net := newTestEnclaveNet(t)
	registry := NewSshKeyRegistry(newTestSshConfigClient(t, net))
	parent := net.device("ssh compromised parent", net.member)
	child := net.device("ssh parked child", net.member)
	net.admitDevice(net.sponsorDevice, parent, 0)
	since := net.n + 1
	net.admitDevice(parent, child, 0)
	public := testConfigDeviceKey("ssh parked signer").Public().(ed25519.PublicKey)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	testFileSshKey(net, child, testConfigId("ssh parked key"), public)
	if owner, ok := registry.Sidecar(key); !ok || owner != child.sidecarId {
		t.Fatal("the child's SSH key did not start live")
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(parent, since))
	if !net.log.State().Parked(child.sidecarId) {
		t.Fatal("the signed revocation did not park the child")
	}
	requireTestSshUnknownKey(t, registry, key)
}

// The host key must belong to the exact enclave incarnation and equal the key its evidence bound.
func TestSshKeyRegistryHostKey(t *testing.T) {
	net := newTestEnclaveNet(t)
	registry := NewSshKeyRegistry(newTestSshConfigClient(t, net))
	enclaveId := testConfigId("ssh host enclave")
	incarnation := net.incarnation("ssh host incarnation")
	attested := testConfigDeviceKey("ssh attested public key").Public().(ed25519.PublicKey)
	foreign := testConfigDeviceKey("ssh wrong public key").Public().(ed25519.PublicKey)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	testFileSshKey(net, net.sponsorDevice, testConfigId("ssh ordinary member key"), foreign)
	if _, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("an unapplied host registration gave %v", err)
	}
	testFileSshKey(net, incarnation, testConfigId("ssh enclave host key"), attested)
	want, err := ssh.NewPublicKey(attested)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); err != nil ||
		got == nil || !bytes.Equal(got.Marshal(), want.Marshal()) {
		t.Fatalf("the signed key of this incarnation did not match its attestation: %v", err)
	}
	for _, c := range []struct {
		enclaveId Id
		sidecarId Id
		public    ed25519.PublicKey
	}{
		{enclaveId: testConfigId("a different enclave"), sidecarId: incarnation.sidecarId, public: attested},
		{enclaveId: enclaveId, sidecarId: net.sponsorDevice.sidecarId, public: foreign},
		{enclaveId: enclaveId, sidecarId: incarnation.sidecarId, public: foreign},
	} {
		if got, err := registry.HostKey(c.enclaveId, c.sidecarId, c.public); got != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
			t.Fatalf("a mismatched host binding gave %v", err)
		}
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: incarnation.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if got, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); got != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("a stopped incarnation's host binding gave %v", err)
	}
}

// A snapshot read waits for concurrent config bookkeeping before deciding the standing key.
func TestSshKeyRegistryWaitsForConfigRead(t *testing.T) {
	net := newTestEnclaveNet(t)
	client := newTestSshConfigClient(t, net)
	registry := NewSshKeyRegistry(client)
	enclaveId := testConfigId("SSH registry concurrency enclave")
	incarnation := net.incarnation("SSH registry concurrency incarnation")
	public := testConfigDeviceKey("SSH registry concurrency public key").Public().(ed25519.PublicKey)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	testFileSshKey(net, incarnation, testConfigId("SSH registry concurrency key"), public)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, lookup := range []struct {
		name string
		lock *sync.Mutex
		read func() bool
	}{
		{name: "sidecar", lock: &client.stateLock, read: func() bool {
			owner, ok := registry.Sidecar(key)
			return ok && owner == incarnation.sidecarId
		}},
		{name: "host", lock: &net.log.stateLock, read: func() bool {
			host, err := registry.HostKey(enclaveId, incarnation.sidecarId, public)
			return err == nil && host != nil && bytes.Equal(host.Marshal(), key.Marshal())
		}},
	} {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result := make(chan bool, 1)
			func() {
				lookup.lock.Lock()
				defer lookup.lock.Unlock()
				go func() {
					result <- lookup.read()
				}()
				testWaitForSshRegistryLock(t, ctx, result)
			}()
			select {
			case found := <-result:
				if !found {
					t.Fatalf("%s: the verified key was unavailable after the state lock was released", lookup.name)
				}
			case <-ctx.Done():
				t.Fatalf("%s: %v", lookup.name, ctx.Err())
			}
		}()
	}
}

// Observes the actual mutex wait before releasing it so scheduling cannot let a TryLock pass the regression.
func testWaitForSshRegistryLock(t *testing.T, ctx context.Context, result <-chan bool) {
	t.Helper()
	stacks := make([]byte, 1024*1024)
	for {
		select {
		case found := <-result:
			t.Fatalf("lookup answered %t while its state lock was held", found)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		default:
		}
		n := runtime.Stack(stacks, true)
		for _, stack := range bytes.Split(stacks[:n], []byte("\n\n")) {
			if bytes.Contains(stack, []byte("[sync.Mutex.Lock]")) &&
				bytes.Contains(stack, []byte(".sshKeyConfigState(")) {
				return
			}
		}
		runtime.Gosched()
	}
}

// Opens just the registered production key component on the fixture sidecar.
func testSshComponent(t *testing.T, device *Sidecar) *SshKeys {
	t.Helper()
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == sshKeysComponentName {
			device.compute.Store(newSidecarComputeComponents(device, []*sidecarComputeRegistration{registration}))
			keys, err := device.SshDeviceKeys()
			if err != nil {
				t.Fatal(err)
			}
			return keys
		}
	}
	t.Fatal("the SSH key component did not register")
	return nil
}

// The synthetic binding, its protected token and the keys used to prepare a new client generation.
type testSshEnrollment struct {
	binding *SidecarIdentityBinding
	secrets SidecarSecrets
	keys    *sidecarIdentityKeys
	token   string
}

// An enrollment with the older committed record whose generation appears only in the signed binding.
func newTestSshLocalEnrollment(t *testing.T) (*SidecarInstance, *testSshEnrollment) {
	t.Helper()
	binding := testBindingFields()
	binding.IssuedAt = time.Now()
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newTestSshEnrollment(t, binding, keys, 0)
}

// Commits a signed binding and token to the synthetic instance's network, using the regular persistent records.
func newTestSshEnrollment(t *testing.T, binding *SidecarIdentityBinding, keys *sidecarIdentityKeys,
	recordGeneration int64,
) (*SidecarInstance, *testSshEnrollment) {
	t.Helper()
	t.Cleanup(keys.erase)
	instance, secrets := newIdentityTestSecrets(t, binding.NetworkId)
	token := testPersistSshEnrollment(t, secrets, keys, binding)
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId:         binding.NetworkId,
		SidecarId:         binding.SidecarId,
		ClientId:          binding.ClientId,
		ConnectInstanceId: testConfigId("SSH registration connect instance"),
		Generation:        recordGeneration,
	}); err != nil {
		t.Fatal(err)
	}
	return instance, &testSshEnrollment{binding: binding, secrets: secrets, keys: keys, token: token}
}

// Seals both parts of an enrollment. The network record commits separately, as it does in enrollment.
func testPersistSshEnrollment(t *testing.T, secrets SidecarSecrets, keys *sidecarIdentityKeys,
	binding *SidecarIdentityBinding,
) string {
	t.Helper()
	signed, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, keys, signed); err != nil {
		t.Fatal(err)
	}
	token := testSshTokenOf(binding.NetworkId, binding.ClientId, binding.IssuedAt, time.Hour)
	if err := persistSidecarByJwt(secrets, token); err != nil {
		t.Fatal(err)
	}
	return token
}

// Reopens the stored client as a verified paused Sidecar without starting a connection or a run loop.
func newTestSshEnrolledSidecar(t *testing.T, instance *SidecarInstance, networkId Id) *Sidecar {
	t.Helper()
	device := newSidecarBase(nil, cheapKeychainSettings())
	t.Cleanup(device.Close)
	device.instance = instance
	device.networkId = &networkId
	if err := device.adoptIdentity(instance.secrets(networkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
	identity := device.Identity()
	if identity == nil {
		t.Fatal("the fixture did not load its stored identity")
	}
	device.publishPausedEnrollment(identity.Generation)
	if device.lifecycleState() != SidecarStateOffline {
		t.Fatal("the fixture did not open its committed enrollment")
	}
	return device
}

// A synthetic stored or installed client token, dated against the fixture's clock.
func testSshTokenOf(networkId Id, clientId Id, now time.Time, lifetime time.Duration) string {
	return testClientJwt(fmt.Sprintf(`{"jti":%q,"iat":%d,"exp":%d,"network_id":%q,"client_id":%q}`,
		NewId().String(), now.Add(-2*time.Hour).Unix(), now.Add(lifetime).Unix(), networkId, clientId))
}

// A confirmed follower over a synthetic, signed config log. No projection transport or follow loop runs.
func newTestSshConfigClient(t *testing.T, net *testEnclaveNet) *ConfigClient {
	t.Helper()
	client := &ConfigClient{
		args:      &ConfigClientArgs{NetworkId: net.networkId},
		clock:     newTestConfigClock(),
		ctx:       t.Context(),
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	client.configLog.Store(net.log)
	return client
}

// A keychain and an enrolled device whose confirmed act reaches the real config verifier through an in-memory API.
func newTestSshRegistration(t *testing.T) (*Sidecar, *testEnclaveNet, *ConfigClient, *testSshConfigTransport) {
	t.Helper()
	net := newTestEnclaveNet(t)
	binding := testBindingFields()
	binding.NetworkId = net.networkId
	binding.SidecarId = net.sponsorDevice.sidecarId
	binding.IssuedAt = time.UnixMilli(net.timeMs)
	_, clientSeed := testBindingSeeds()
	identityKeys := &sidecarIdentityKeys{identitySeed: net.sponsorDevice.key.Seed(), clientKeySeed: clientSeed}
	instance, _ := newTestSshEnrollment(t, binding, identityKeys, binding.Generation)
	client := newTestSshConfigClient(t, net)
	local := net.newReader()
	client.configLog.Store(local)
	transport := &testSshConfigTransport{net: net, local: local}
	return newTestSshRegistrationSidecar(t, instance, client, transport), net, client, transport
}

// Restores the enrolled client with a fresh API instance. The transport and follower keep their separate pins.
func newTestSshRegistrationSidecar(t *testing.T, instance *SidecarInstance, client *ConfigClient, transport *testSshConfigTransport) *Sidecar {
	t.Helper()
	device := newTestSshEnrolledSidecar(t, instance, client.NetworkId())
	device.clock = client.clock
	t.Cleanup(device.InstallAuthority(client.Authority()))
	api, err := newSidecarApi(device.settings, transport, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := loadSidecarByJwt(device.coreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(token)
	device.sidecarApi = api
	return device
}

// Separate signed server and follower logs, with a one-shot reply loss after the server commits.
type testSshConfigTransport struct {
	net         *testEnclaveNet
	local       *ConfigLog
	posts       [][]byte
	committed   []byte
	pin         *bridge.AuthPin
	loseReply   bool
	beforeReply func(context.Context) error
	// the follower learns of an entry some time after its reply, as from a store on another device
	followsLater bool
}

// Delivers the server's signed entries to the local follower through its verifier.
func (self *testSshConfigTransport) publish() error {
	for _, raw := range self.net.entries[self.local.Pin().GetVersion():] {
		verdict, err := self.local.Apply(raw, self.net.source)
		if err != nil {
			return err
		}
		if !verdict.Accepted() {
			return fmt.Errorf("the local follower refused a committed fixture entry: %v", verdict.Refusal)
		}
	}
	return nil
}

// Applies a signed statement and acknowledges a replay of those same bytes at its original pin.
func (self *testSshConfigTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	wire := &sidecarConfigDeltaWire{}
	if err := json.NewDecoder(request.Body).Decode(wire); err != nil || len(wire.Signed) == 0 {
		return nil, errors.New("the fixture received no signed config delta")
	}
	self.posts = append(self.posts, wire.Signed)
	if !bytes.Equal(wire.Signed, self.committed) {
		verdict := self.net.push(self.net.makeEntry(bridge.AuthEntryKindStatement, wire.Signed))
		if !verdict.Accepted() {
			return nil, fmt.Errorf("the signed fixture statement did not apply: %v", verdict.Refusal)
		}
		self.committed = wire.Signed
		self.pin = self.net.log.Pin()
	}
	if self.loseReply {
		self.loseReply = false
		return nil, errors.New("the fixture lost the reply after signed application")
	}
	if self.beforeReply != nil {
		if err := self.beforeReply(request.Context()); err != nil {
			return nil, err
		}
	}
	if !self.followsLater {
		if err := self.publish(); err != nil {
			return nil, err
		}
	}
	pin := self.pin
	answer, err := json.Marshal(&sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(answer)),
		Request:    request,
	}, nil
}

// The registration that the core's act signed for the local fixture.
func newTestSshRegisteredKey(t *testing.T, raw []byte) *protocol.KeyRegister {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		t.Fatal(err)
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(signed.GetBody(), register); err != nil {
		t.Fatal(err)
	}
	return register
}

// Applies the signed key row of a synthetic device or incarnation.
func testFileSshKey(net *testEnclaveNet, device testConfigDevice, keyId Id, public ed25519.PublicKey) {
	register := &protocol.KeyRegister{
		Header: net.header(), KeyId: keyId.Bytes(), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		PublicKey: public, Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, NotAfter: net.timeMs + time.Hour.Milliseconds(),
	}
	row := net.log.State().SidecarRow(device.sidecarId)
	register.MemberId = row.GetMemberId()
	net.mustPost(device, bridge.SignedType_SIGNED_KEY_REGISTER, register)
}

// Checks that an offered key names no standing sidecar.
func requireTestSshUnknownKey(t *testing.T, registry *SshKeyRegistry, key ssh.PublicKey) {
	t.Helper()
	if owner, ok := registry.Sidecar(key); ok || owner != (Id{}) {
		t.Fatalf("an unavailable key resolved to %s, %t", owner, ok)
	}
}
