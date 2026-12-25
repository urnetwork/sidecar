//go:build !sidecar_http && !ios_extension

// A key rotation on a device that serves custom hosts beside its network's names (§13.8, DESIGN-DETAILS 17.2.12). certs
// issues the network's certificate on the new key within minutes; a custom host's comes from the customer's own ordering
// desktop, which may be days away, and the swap drops everything on the old key.

package sidecar

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

// The newest row on key for the network's set, or for the custom host's when custom.
func (self *tlsCertFixture) rowOn(key *TlsDeviceKey, custom bool) Id {
	self.t.Helper()
	set := self.networkSet()
	if custom {
		set = []string{tlsCertTestCustom}
	}
	setSha256, err := TlsIdentifierSetHash(set)
	if err != nil {
		self.t.Fatal(err)
	}
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	for _, row := range slices.Backward(self.api.rows) {
		if [sha256.Size]byte(row.SpkiSha256) == key.SpkiSha256() && [sha256.Size]byte(row.IdentifierSetSha256) == setSha256 {
			return row.CertId
		}
	}
	self.t.Fatalf("no row on the key, custom %t", custom)
	return Id{}
}

// Whether the network's names, and the custom host, are served on key now.
func (self *tlsCertFixture) servedOn(key *TlsDeviceKey) (network bool, custom bool) {
	now := self.clock.Now()
	networkCertificate := self.manager.IssuedTlsCertificate(self.networkSet(), now)
	customCertificate := self.manager.IssuedTlsCertificate([]string{tlsCertTestCustom}, now)
	return networkCertificate != nil && tlsCertOnKey(networkCertificate, key), customCertificate != nil && tlsCertOnKey(customCertificate, key)
}

// A device serving its network's names and one custom host, whose key a rotation for reason is replacing: the network's
// certificate on the new key has issued and installed, the custom host's waits for its desktop.
func newRotatingTlsCertFixture(t *testing.T, reason TlsKeyRotationReason, customLifetime time.Duration, configure func(settings *SidecarTlsSettings)) (fixture *tlsCertFixture, old *TlsDeviceKey, next *TlsDeviceKey) {
	t.Helper()
	fixture = newAttachedTlsCertFixture(t)
	if configure != nil {
		configure(fixture.settings)
	}
	fixture.ensureIssued()
	fixture.setCustomHosts(tlsCertTestCustom)
	fixture.mustSync()
	old, _, err := fixture.keys.TlsKeys()
	if err != nil {
		t.Fatal(err)
	}
	fixture.api.issue(fixture.rowOn(old, true), customLifetime)
	fixture.mustSync()
	if network, custom := fixture.servedOn(old); !network || !custom {
		t.Fatalf("before the rotation: network %t, custom host %t", network, custom)
	}
	next = fixture.rotate(reason)
	return fixture, old, next
}

// Rotates for reason and issues the network's certificate on the new key, which it answers.
func (self *tlsCertFixture) rotate(reason TlsKeyRotationReason) *TlsDeviceKey {
	self.t.Helper()
	if err := self.manager.RotateTlsKey(self.t.Context(), reason); err != nil {
		self.t.Fatal(err)
	}
	self.settleLoop()
	_, next, err := self.keys.TlsKeys()
	if err != nil || next == nil {
		self.t.Fatalf("no pending key: %v", err)
	}
	self.api.issue(self.rowOn(next, false), tlsCertTestLifetime)
	self.mustSync()
	return next
}

// A requested or scheduled rotation takes no custom host down: the old key serves until each host's own certificate on
// the new one is installed, with nothing ordered twice in between, whichever call asks.
func TestTlsCertManagerRotationWaitsForACustomHostsOwnChain(t *testing.T) {
	for _, reason := range []TlsKeyRotationReason{TlsKeyRotationScheduled, TlsKeyRotationRequest} {
		fixture, old, next := newRotatingTlsCertFixture(t, reason, tlsCertTestLifetime, nil)
		orderCount := fixture.api.orderCount()
		for pass := range 3 {
			if network, custom := fixture.servedOn(old); !network || !custom {
				t.Fatalf("reason %d, pass %d while the custom host waits: network %t, custom host %t", reason, pass, network, custom)
			}
			certificate, err := fixture.manager.EnsureTlsCertificate(t.Context())
			if err != nil || !tlsCertOnKey(certificate, old) {
				t.Fatalf("reason %d, an ask while the custom host waits: %v", reason, err)
			}
			fixture.clock.advance(24 * time.Hour)
			fixture.mustSync()
		}
		if fixture.api.orderCount() != orderCount {
			t.Errorf("reason %d: %d orders more while the custom host waited", reason, fixture.api.orderCount()-orderCount)
		}

		fixture.api.issue(fixture.rowOn(next, true), tlsCertTestLifetime)
		fixture.mustSync()
		current, pending, err := fixture.keys.TlsKeys()
		if err != nil || pending != nil || current.SpkiSha256() != next.SpkiSha256() {
			t.Fatalf("reason %d: the new key was not promoted once the custom host's chain was on it: %v", reason, err)
		}
		if network, custom := fixture.servedOn(next); !network || !custom {
			t.Errorf("reason %d, after the swap: network %t, custom host %t", reason, network, custom)
		}
		if 0 < len(fixture.api.revokes) {
			t.Errorf("reason %d: %d revocations", reason, len(fixture.api.revokes))
		}
	}
}

// The wait has an end: KeyRotationCustomWait, or the network's own certificate on the old key coming to its end, whose
// names must not go down for a custom host's. A host the device no longer serves holds nothing.
func TestTlsCertManagerRotationWaitForACustomHostEnds(t *testing.T) {
	promoted := func(fixture *tlsCertFixture, next *TlsDeviceKey) bool {
		current, pending, err := fixture.keys.TlsKeys()
		return err == nil && pending == nil && current.SpkiSha256() == next.SpkiSha256()
	}
	fixture, old, next := newRotatingTlsCertFixture(t, TlsKeyRotationRequest, tlsCertTestLifetime, nil)
	fixture.clock.advance(fixture.settings.KeyRotationCustomWait - time.Hour)
	fixture.mustSync()
	if network, custom := fixture.servedOn(old); !network || !custom || promoted(fixture, next) {
		t.Fatalf("an hour before the wait's end: network %t, custom host %t", network, custom)
	}
	fixture.clock.advance(time.Hour)
	fixture.mustSync()
	if network, _ := fixture.servedOn(next); !network || !promoted(fixture, next) {
		t.Error("the new key does not serve at the wait's end")
	}

	// the old network certificate ends before a wait set longer than it
	fixture, _, next = newRotatingTlsCertFixture(t, TlsKeyRotationRequest, 2*tlsCertTestLifetime, func(settings *SidecarTlsSettings) {
		settings.KeyRotationCustomWait = 2 * tlsCertTestLifetime
	})
	fixture.clock.advance(tlsCertTestLifetime - 90*time.Minute)
	if fixture.manager.IssuedTlsCertificate(fixture.networkSet(), fixture.clock.Now()) == nil {
		t.Fatal("the old network certificate ended before the pass")
	}
	fixture.mustSync()
	if network, _ := fixture.servedOn(next); !network || !promoted(fixture, next) {
		t.Error("the new key does not serve before the old network certificate ends")
	}

	fixture, _, next = newRotatingTlsCertFixture(t, TlsKeyRotationRequest, tlsCertTestLifetime, nil)
	fixture.setCustomHosts()
	fixture.mustSync()
	if !promoted(fixture, next) {
		t.Error("a custom host the device no longer serves held the new key back")
	}
}

// After suspicion the swap waits for nothing, and every certificate on a key it drops is revoked with keyCompromise,
// once: the network's, a custom host's, and those on a successor that a rotation for another reason had pending in the
// same keychain record.
func TestTlsCertManagerSuspicionRevokesEveryCertificateOnTheKeysItDrops(t *testing.T) {
	fixture, old, dropped := newRotatingTlsCertFixture(t, TlsKeyRotationRequest, tlsCertTestLifetime, nil)
	want := []Id{fixture.rowOn(old, false), fixture.rowOn(old, true), fixture.rowOn(dropped, false)}
	next := fixture.rotate(TlsKeyRotationSuspicion)
	if next.SpkiSha256() == dropped.SpkiSha256() || next.Reason() != TlsKeyRotationSuspicion {
		t.Fatal("a suspicion kept the successor that was pending")
	}
	current, pending, err := fixture.keys.TlsKeys()
	if err != nil || pending != nil || current.SpkiSha256() != next.SpkiSha256() {
		t.Fatalf("the suspected key was not replaced as the network's certificate installed: %v", err)
	}
	for range 3 {
		fixture.mustSync()
	}
	got := []Id{}
	for _, revoke := range fixture.api.revokes {
		if !revoke.KeyCompromise {
			t.Errorf("%s revoked without keyCompromise", revoke.CertId)
		}
		got = append(got, revoke.CertId)
	}
	slices.SortFunc(want, Id.Cmp)
	slices.SortFunc(got, Id.Cmp)
	if !slices.Equal(got, want) {
		t.Errorf("revoked %v, want %v", got, want)
	}
}
