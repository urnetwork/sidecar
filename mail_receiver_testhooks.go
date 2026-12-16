//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// A receiver's keys for a test outside this package (STORAGE-814 T58; FS-137 on T2, sidecartest/mailworld/community.go):
// TlsDeviceKey has no exported constructor, since only a Sidecar's keychain makes one, so a world that runs a real
// MailReceiver without a Sidecar takes its key from here. One key, made at the clock's now and reported to the privacy
// harness as every device key is, and a self-signed leaf on it for whatever names the receiver asks, as a device
// presents before §13 issues a chain (§13.8). No rotation and no issued chain: the receiver's own tests cover those.
//
// Nothing here holds or derives a network key. Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import (
	"crypto/tls"
)

// MailReceiverKeys for a test: see the file header. Safe for concurrent use.
type MailReceiverTestKeys struct {
	clock    Clock
	settings *SidecarTlsSettings
	key      *TlsDeviceKey
}

var _ MailReceiverKeys = (*MailReceiverTestKeys)(nil)

// One key made at clock's now, nil being real time.
func NewMailReceiverTestKeys(clock Clock) (*MailReceiverTestKeys, error) {
	clock = clockOrReal(clock)
	key, err := newTlsDeviceKey(clock.Now(), TlsKeyRotationNone)
	if err != nil {
		return nil, err
	}
	return &MailReceiverTestKeys{clock: clock, settings: DefaultSidecarTlsSettings(), key: key}, nil
}

// The SHA-256 of the key's SPKI: what its TLSA names and what a handshake on it presents.
func (self *MailReceiverTestKeys) SpkiSha256() []byte {
	spkiSha256 := self.key.SpkiSha256()
	return spkiSha256[:]
}

// See MailReceiverKeys: the one key, and no successor.
func (self *MailReceiverTestKeys) TlsKeys() (*TlsDeviceKey, *TlsDeviceKey, error) {
	return self.key, nil, nil
}

// See MailReceiverKeys: a self-signed leaf on the key for names, made at the clock's now.
func (self *MailReceiverTestKeys) TlsDeviceCertificate(names []string) (*tls.Certificate, error) {
	return newTlsSelfSignedCertificate(self.key, names, self.clock.Now(), self.settings)
}
