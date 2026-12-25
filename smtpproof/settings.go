package smtpproof

import (
	"errors"
	"fmt"
)

// The proofs' own settings (DESIGN-DETAILS 3.2.8; QD-702): every limit the relation, the circuits and the
// gate share. Each is a protocol value, so its default is the one place it is set, and a deployment never
// changes one on one side alone: a prover and a verifier each carry a value of DefaultProofSettings.

type ProofSettings struct {
	// TLS's record bounds: 16,384 octets of content, 16,640 of ciphertext.
	RecordContentMaxByteCount    int
	RecordCiphertextMaxByteCount int
	// RFC 5321's: a local part of 64 octets, a domain of 255, a label of 63.
	LocalMaxByteCount  int
	DomainMaxByteCount int
	LabelMaxByteCount  int
	// The header block: at most 16,384 octets in at most 16 records, each but the last at least 128
	// octets, longer than any literal Z5 reads, so a literal straddles at most one boundary, and the last
	// at least 4, its final CRLF CRLF.
	HeaderBlockMaxByteCount      int
	HeaderRecordMaxCount         int
	HeaderRecordMinByteCount     int
	HeaderLastRecordMinByteCount int
	// The longest line Z5 reads as a literal, an address in it, and the signature's tags: 124, 93, 93.
	LiteralLineMaxByteCount    int
	LiteralAddressMaxByteCount int
	LiteralTagMaxByteCount     int
	// Octets between a scan's pinned states: 32.
	ScanPinInterval int
	// Recipients a connection holds: §20.4's largest, 100.
	RecipientMaxCount int
	// Parts a connection takes, and client records a part opens: 8,192 and 64.
	PartMaxCount       int
	PartRecordMaxCount int
}

// A fresh value each call.
func DefaultProofSettings() *ProofSettings {
	return &ProofSettings{
		RecordContentMaxByteCount:    16 * 1024,
		RecordCiphertextMaxByteCount: 16*1024 + 256,
		LocalMaxByteCount:            64,
		DomainMaxByteCount:           255,
		LabelMaxByteCount:            63,
		HeaderBlockMaxByteCount:      16 * 1024,
		HeaderRecordMaxCount:         16,
		HeaderRecordMinByteCount:     128,
		HeaderLastRecordMinByteCount: 4,
		LiteralLineMaxByteCount:      124,
		LiteralAddressMaxByteCount:   93,
		LiteralTagMaxByteCount:       93,
		ScanPinInterval:              32,
		RecipientMaxCount:            100,
		PartMaxCount:                 8192,
		PartRecordMaxCount:           64,
	}
}

// How the sender cuts a header block of length octets into records, by length alone (DESIGN-DETAILS
// 3.2.4's split): headBytes in the first record and restBytes in each later one, the last moved up to
// HeaderLastRecordMinByteCount from the record before it. The cut tells the edge nothing past the length it
// sees. A block past HeaderBlockMaxByteCount, or one that needs more than HeaderRecordMaxCount records, has
// no cut.
func (self *ProofSettings) headerCut(length int, headBytes int, restBytes int) ([]int, error) {
	if length < self.HeaderLastRecordMinByteCount || self.HeaderBlockMaxByteCount < length {
		return nil, fmt.Errorf("a header block of %d octets", length)
	}
	if headBytes < self.HeaderRecordMinByteCount || restBytes < self.HeaderRecordMinByteCount {
		return nil, errors.New("header records shorter than a record must be")
	}
	if length <= headBytes {
		return []int{length}, nil
	}
	sizes := []int{headBytes}
	left := length - headBytes
	for restBytes < left {
		sizes = append(sizes, restBytes)
		left -= restBytes
	}
	sizes = append(sizes, left)
	if short := self.HeaderLastRecordMinByteCount - left; 0 < short {
		sizes[len(sizes)-2] -= short
		sizes[len(sizes)-1] += short
	}
	if self.HeaderRecordMaxCount < len(sizes) {
		return nil, fmt.Errorf("a header block of %d octets takes %d records", length, len(sizes))
	}
	return sizes, nil
}

// Whether a cut is one the edge accepts (DESIGN-DETAILS 3.2.4): 1 to HeaderRecordMaxCount records, every
// one but the last at least HeaderRecordMinByteCount octets, the last at least
// HeaderLastRecordMinByteCount.
func (self *ProofSettings) headerCutAccepted(sizes []int) bool {
	if len(sizes) == 0 || self.HeaderRecordMaxCount < len(sizes) {
		return false
	}
	for i, size := range sizes {
		minimum := self.HeaderRecordMinByteCount
		if i == len(sizes)-1 {
			minimum = self.HeaderLastRecordMinByteCount
		}
		if size < minimum {
			return false
		}
	}
	return true
}

// A client record's role from its position alone (DESIGN-DETAILS 3.2.5's table), offset counting from
// the first application record f: EHLO, MAIL, recipientCount RCPTs, then BDAT's command or DATA, then
// headerRecordCount header records, then body. Body is BDAT's unopened chunk or DATA's records; the end
// mark and QUIT are the last part's to name, at the end of what it opens. headerRecordCount is 0 until
// the part that opens the header block's first record has named it.
func recordRoleAt(offset uint64, recipientCount uint32, mode uint32, headerRecordCount uint32) (recordRole, error) {
	envelopeEnd := 2 + uint64(recipientCount)
	switch {
	case recipientCount == 0:
		return 0, errors.New("a transaction names at least one recipient")
	case offset == 0:
		return recordRoleEhlo, nil
	case offset == 1:
		return recordRoleMail, nil
	case offset < envelopeEnd:
		return recordRoleRcpt, nil
	case offset == envelopeEnd && mode == partModeBdat:
		return recordRoleBdat, nil
	case offset == envelopeEnd && mode == partModeData:
		return recordRoleData, nil
	case offset == envelopeEnd:
		return 0, fmt.Errorf("mode %d has no record at the envelope's end", mode)
	case headerRecordCount == 0:
		return 0, errors.New("no header record count is named yet")
	case offset <= envelopeEnd+uint64(headerRecordCount):
		return recordRoleHeaderBlock, nil
	default:
		return recordRoleBody, nil
	}
}
