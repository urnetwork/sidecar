// Package mailreport holds the common format used by the SMTP intake and
// the on-device reader. Only a reader supplies a repository drop key.
package mailreport

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"time"
)

// The version, KEM, AEAD and chunk framing belong to the report format.
const (
	Version = 1
	Info    = "UR smtp 1.0 report"
	// X-Wing's encapsulation.
	EncapsulationByteCount = 1120
	// AES-128-GCM's tag.
	TagByteCount = 16
)

// A sealed copy that does not open: the wrong key, another row's copy, or bytes changed.
var ErrSmtpSealedReportOpen = errors.New("smtp sealed report does not open")

// One copy's associated data for a chunk.
func Aad(networkId [16]byte, arrival time.Time, final bool) []byte {
	aad := make([]byte, 0, 1+16+8+1)
	aad = append(aad, Version)
	aad = append(aad, networkId[:]...)
	aad = binary.BigEndian.AppendUint64(aad, uint64(arrival.UnixMilli()))
	if final {
		return append(aad, 1)
	}
	return append(aad, 0)
}

// Open one complete, row-bound copy with the existing HPKE chunk sequence.
func Open(privateKey hpke.PrivateKey, networkId [16]byte, arrival time.Time, sealed []byte, chunkByteCount int) ([]byte, error) {
	if chunkByteCount <= 0 || len(sealed) < 1+EncapsulationByteCount+TagByteCount || sealed[0] != Version {
		return nil, ErrSmtpSealedReportOpen
	}
	recipient, err := hpke.NewRecipient(sealed[1:1+EncapsulationByteCount], privateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(Info))
	if err != nil {
		return nil, ErrSmtpSealedReportOpen
	}
	ciphertext := sealed[1+EncapsulationByteCount:]
	blockByteCount := chunkByteCount + TagByteCount
	raw := make([]byte, 0, len(ciphertext))
	for 0 < len(ciphertext) {
		final := len(ciphertext) <= blockByteCount
		block := ciphertext[:min(blockByteCount, len(ciphertext))]
		if len(block) < TagByteCount {
			return nil, ErrSmtpSealedReportOpen
		}
		plaintext, err := recipient.Open(Aad(networkId, arrival, final), block)
		if err != nil {
			return nil, ErrSmtpSealedReportOpen
		}
		raw = append(raw, plaintext...)
		ciphertext = ciphertext[len(block):]
	}
	return raw, nil
}
