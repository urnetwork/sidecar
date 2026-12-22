//go:build !ios_extension && !sidecar_http

// The common report format used by the SMTP intake and
// the on-device reader. Only a reader supplies a repository drop key.
package sidecar

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"time"
)

// The version, KEM, AEAD and chunk framing belong to the report format.
const (
	MailReportVersion = 1
	MailReportInfo    = "UR smtp 1.0 report"
	// X-Wing encapsulation size.
	mailReportEncapsulationByteCount = 1120
	// AES-128-GCM's tag.
	MailReportTagByteCount = 16
)

// A sealed copy that does not open: the wrong key, another row's copy, or bytes changed.
var ErrSmtpSealedReportOpen = errors.New("smtp sealed report does not open")

// One copy's associated data for a chunk.
func MailReportAad(networkId Id, arrival time.Time, final bool) []byte {
	aad := make([]byte, 0, 1+16+8+1)
	aad = append(aad, MailReportVersion)
	aad = append(aad, networkId[:]...)
	aad = binary.BigEndian.AppendUint64(aad, uint64(arrival.UnixMilli()))
	if final {
		return append(aad, 1)
	}
	return append(aad, 0)
}

// Open one complete, row-bound copy with the existing HPKE chunk sequence.
func OpenMailReport(privateKey hpke.PrivateKey, networkId Id, arrival time.Time, sealed []byte, chunkByteCount int) ([]byte, error) {
	if chunkByteCount <= 0 || len(sealed) < 1+mailReportEncapsulationByteCount+MailReportTagByteCount || sealed[0] != MailReportVersion {
		return nil, ErrSmtpSealedReportOpen
	}
	recipient, err := hpke.NewRecipient(sealed[1:1+mailReportEncapsulationByteCount], privateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(MailReportInfo))
	if err != nil {
		return nil, ErrSmtpSealedReportOpen
	}
	ciphertext := sealed[1+mailReportEncapsulationByteCount:]
	blockByteCount := chunkByteCount + MailReportTagByteCount
	raw := make([]byte, 0, len(ciphertext))
	for 0 < len(ciphertext) {
		final := len(ciphertext) <= blockByteCount
		block := ciphertext[:min(blockByteCount, len(ciphertext))]
		if len(block) < MailReportTagByteCount {
			return nil, ErrSmtpSealedReportOpen
		}
		plaintext, err := recipient.Open(MailReportAad(networkId, arrival, final), block)
		if err != nil {
			return nil, ErrSmtpSealedReportOpen
		}
		raw = append(raw, plaintext...)
		ciphertext = ciphertext[len(block):]
	}
	return raw, nil
}
