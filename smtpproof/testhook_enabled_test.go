//go:build sidecar_testhooks

// The twin of testhook_test.go: under the tag, this package's call sites reach what sidecartest
// installs through the root, so the privacy harness sees every key the TLS client derives.

package smtpproof

import (
	"bytes"
	"context"
	"crypto/tls"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Whether FS-31's rows also run each part's circuit beside the relation (fs31Backend): the plain leg does.
const testCircuitsRun = false

// Records what the hooks report. Hooks run on the client's goroutine and the server's, so this locks.
type testHookLog struct {
	stateLock   sync.Mutex
	kindSecrets map[string][]byte
	names       []string
}

func testInstallHookLog(t *testing.T) *testHookLog {
	t.Helper()
	log := &testHookLog{kindSecrets: map[string][]byte{}}
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	sidecar.SetTestHooks(&sidecar.TestHooks{
		Secret: func(kind string, secret []byte) {
			log.stateLock.Lock()
			defer log.stateLock.Unlock()
			log.kindSecrets[kind] = secret
		},
		Barrier: func(name string, key string) {
			log.stateLock.Lock()
			defer log.stateLock.Unlock()
			log.names = append(log.names, name)
		},
	})
	return log
}

// The privacy harness refuses to look for a secret of fewer than 16 bytes, which stand in other bytes by chance: an IV of
// 12 or a salt of 4 handed to the hook fails every world it is used in, and hides nothing its key does not.
func (self *testHookLog) checkLengths(t *testing.T) {
	t.Helper()
	const minByteCount = 16
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for kind, secret := range self.kindSecrets {
		if len(secret) < minByteCount {
			t.Errorf("%s reached the hook with %d bytes", kind, len(secret))
		}
	}
}

func TestHooksSeeEveryTls13Secret(t *testing.T) {
	log := testInstallHookLog(t)
	pair := testHandshake(t, &tls.Config{
		Certificates: []tls.Certificate{testEcdsaCertificate(t)},
		MinVersion:   tls.VersionTLS13,
	}, testClientSettings())
	result := pair.result

	for kind, secret := range map[string][]byte{
		"tls13_hs":         result.handshakeSecret,
		"tls13_shts":       result.shts,
		"tls13_ms":         result.masterSecret,
		"tls13_client_key": result.clientKey,
		"tls13_server_key": result.serverKey,
	} {
		if !bytes.Equal(log.kindSecrets[kind], secret) {
			t.Errorf("%s: hooked %x, want %x", kind, log.kindSecrets[kind], secret)
		}
	}
	for _, kind := range []string{
		"tls_ecdhe_private", "tls_ecdhe_shared", "tls13_chts", "tls13_cats", "tls13_sats",
		"tls13_client_handshake_key", "tls13_server_handshake_key",
	} {
		if len(log.kindSecrets[kind]) == 0 {
			t.Errorf("%s was never hooked", kind)
		}
	}
	log.checkLengths(t)
	for _, name := range []string{"tls.handshake.before", "tls.handshake.after"} {
		if !slices.Contains(log.names, name) {
			t.Errorf("barrier %s never reached", name)
		}
	}
}

func TestHooksSeeWhatTheEdgeHolds(t *testing.T) {
	// the edge's one secret and what it derives, so the privacy harness can look for them where they
	// must not be (D-SMTP-10)
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	log := testInstallHookLog(t)
	fixture.replayHandshake(t, fixture.gate(&testFixedVerifier{}))
	for _, kind := range []string{"edge_shts", "edge_server_handshake_key"} {
		if len(log.kindSecrets[kind]) == 0 {
			t.Errorf("%s was never hooked", kind)
		}
	}
	log.checkLengths(t)
}

// A device measures itself in any world that has mail, so what a measure hands the hook has to be what the privacy harness
// can look for.
func TestHooksSeeTheKeysOfAMeasure(t *testing.T) {
	for version, suite := range map[uint16]uint16{tlsVersion13: tls.TLS_AES_128_GCM_SHA256, tlsVersion12: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256} {
		log := testInstallHookLog(t)
		if _, _, err := newMeasureSession(version, suite, nil); err != nil {
			t.Fatal(err)
		}
		log.checkLengths(t)
		for _, kind := range []string{"measure_client_key", "measure_server_key"} {
			if len(log.kindSecrets[kind]) == 0 {
				t.Errorf("version %x: %s was never hooked", version, kind)
			}
		}
	}
}

func TestHooksSeeEveryTls12Secret(t *testing.T) {
	log := testInstallHookLog(t)
	pair := testHandshake(t, &tls.Config{
		Certificates: []tls.Certificate{testEcdsaCertificate(t)},
		MaxVersion:   tls.VersionTLS12,
	}, testClientSettings())
	result := pair.result

	for kind, secret := range map[string][]byte{
		"tls12_master_secret": result.masterSecret,
		"tls12_client_key":    result.clientKey,
		"tls12_server_key":    result.serverKey,
	} {
		if !bytes.Equal(log.kindSecrets[kind], secret) {
			t.Errorf("%s: hooked %x, want %x", kind, log.kindSecrets[kind], secret)
		}
	}
	log.checkLengths(t)
}

func TestAServerRecordDuringVerificationHoldsTheMessage(t *testing.T) {
	// E3 step 5's race, forced: a reply relayed while a part verifies is after the part's count, so
	// the message record behind it waits. The barrier also shows no lock is held there: the server
	// record below would deadlock against one.
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		open := testOpen(t, fixture, &testFixedVerifier{})
		open.verifyThrough(t, 2)
		for uint64(len(open.gate.serverRecords)) < fixture.parts[2].ServerRecordCount {
			if err := open.gate.ServerRecord(open.server[0]); err != nil {
				t.Fatal(err)
			}
			open.server = open.server[1:]
		}
		for _, record := range open.client[:3] {
			if _, err := open.gate.ClientRecord(record); err != nil {
				t.Fatal(err)
			}
		}

		reached := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { sidecar.SetTestHooks(nil) })
		sidecar.SetTestHooks(&sidecar.TestHooks{
			Barrier: func(name string, key string) {
				if name == "edge.verify.before" {
					close(reached)
					<-release
				}
			},
		})
		verified := make(chan error, 1)
		go func() {
			_, err := open.gate.VerifyPart(context.Background(), fixture.parts[2])
			verified <- err
		}()
		<-reached

		late := testLateServerRecord(1, 64)
		if err := open.gate.ServerRecord(late); err != nil {
			t.Fatalf("%s: %v", leg.name, err)
		}
		close(release)
		if err := <-verified; err != nil {
			t.Fatalf("%s: %v", leg.name, err)
		}
		sidecar.SetTestHooks(nil)

		// BDAT is a message record, and the part's count predates that reply
		forwarded, err := open.gate.ClientRecord(open.client[3])
		if err != nil || len(forwarded) != 0 {
			t.Errorf("%s: %d forwarded past an uncovered reply, %v", leg.name, len(forwarded), err)
		}
	}
}

// DESIGN-DETAILS 3.2.2: a blind is reported where it is drawn, as the octets the draw produced, and each
// draw reports its own.
func TestHooksSeeEveryCommitBlind(t *testing.T) {
	log := testInstallHookLog(t)
	first, err := newHashBlind("smtp_key_blind")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(log.kindSecrets["smtp_key_blind"], first) {
		t.Errorf("hooked %x, drew %x", log.kindSecrets["smtp_key_blind"], first)
	}
	second, err := newHashBlind("smtp_carry_blind")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(log.kindSecrets["smtp_carry_blind"], second) || bytes.Equal(first, second) {
		t.Error("a second draw was not hooked as its own")
	}
}
