//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"crypto/rand"
	"errors"
	"io"
	"sync/atomic"
	"testing"
)

// Invokes the enrollment fixture once when the real sealed attachment reaches its backend read.
type supportSentReadProbe struct {
	SidecarStoreBackend
	attachmentPath string
	afterOpen      atomic.Pointer[func()]
}

func (self *supportSentReadProbe) Open(path string) (io.ReadCloser, error) {
	reader, err := self.SidecarStoreBackend.Open(path)
	if err == nil && path == self.attachmentPath {
		if call := self.afterOpen.Swap(nil); call != nil {
			(*call)()
		}
	}
	return reader, err
}

// A retained read uses the selected store and discards the result when enrollment changes during the read.
func TestSupportSentBundleRefusesAnEnrollmentChangeDuringRead(t *testing.T) {
	const clientRef = "01010101010101010101010101010101"
	enrollment := &testEnrollment{networkId: NewId(), sidecarId: NewId()}
	backend := &supportSentReadProbe{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		attachmentPath:      networkFilePath(enrollment.networkId, supportStoreName+"/"+supportOutboxName(clientRef, ".0")),
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(enrollment.networkId); err != nil {
		t.Fatal(err)
	}
	enrollment.secrets = instance.secrets(enrollment.networkId, sidecarCoreSecretsNamespace)
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	enrollment.bind(t, 1, keys)
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId, ClientId: enrollment.clientId,
		ConnectInstanceId: NewId(),
	}); err != nil {
		t.Fatal(err)
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	log, err := OpenSupportLog(&SupportLogArgs{Directory: t.TempDir(), Settings: client.Settings(), Deferred: true})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	const version = "99.88.10"
	bundle, err := log.Bundle(&SupportLogBundleArgs{Host: &SupportLogBundleHost{Version: version}})
	if err != nil {
		t.Fatal(err)
	}
	item := &supportOutboxItem{ClientRef: clientRef, State: supportOutboxPosted, Logs: true, Manifest: bundle.Manifest}
	if err := client.storeOutboxItem(item, [][]byte{bundle.Bytes}, bundle); err != nil {
		t.Fatal(err)
	}
	if document, err := running.SupportSentBundleForNetwork(t.Context(), enrollment.networkId, clientRef); err != nil ||
		document == nil || document.Header == nil || document.Header.Version != version {
		t.Fatalf("the unchanged enrollment returned %+v, %v", document, err)
	}
	// Use the real binding fixture to replace the committed enrollment before the reply can leave.
	rebind := func() {
		enrollment.bind(t, 2, keys)
		enrollment.commitReplacement(t, running)
	}
	backend.afterOpen.Store(&rebind)
	if document, err := running.SupportSentBundleForNetwork(t.Context(), enrollment.networkId, clientRef); document != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the read across enrollment replacement returned %+v, %v", document, err)
	}
	if backend.afterOpen.Load() != nil {
		t.Fatal("the read did not reach the attachment")
	}
}

// An open instance retains its enrollment after re-unlocking. A scoped read never opens a cold keychain.
func TestSupportSentBundleScopeRefusesColdKeychain(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	defer enrollment.keys.erase()
	running := newSidecarBase(nil, cheapKeychainSettings())
	running.ctx = t.Context()
	running.instance = instance
	running.networkId = &enrollment.networkId
	if err := running.adoptIdentity(enrollment.secrets); err != nil {
		t.Fatal(err)
	}
	instance.Lock()
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if scope, encoded, err := running.supportSentBundleScope(enrollment.networkId); scope.keychain != nil ||
		len(encoded) != 0 || !errors.Is(err, ErrSupportUnavailable) {
		clear(encoded)
		t.Fatal("the read accepted a cold keychain")
	}
	instance.stateLock.Lock()
	opened := instance.networkIdKeychains[enrollment.networkId]
	instance.stateLock.Unlock()
	if opened != nil {
		t.Fatal("the read populated the cold keychain cache")
	}
}
