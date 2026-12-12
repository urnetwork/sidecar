//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"io"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An entry's decoded metadata and the span of its body in the source.
type storageJoinWireEntry struct {
	*bridge.AuthEntry
	body BlobSource
}

// Read the fields that enter the authorization walk without retaining a copy
// of the unsigned AuthEntry envelope. Protobuf's last correctly typed value
// wins for these singular fields, including body. The caller can check the
// run or spool a pre-base entry before opening its body.
func readStorageJoinEntry(source BlobSource) (*storageJoinWireEntry, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	window := blobTakeChunk()
	defer blobGiveChunk(window)
	wire := &recordWireReader{source: reader, window: window[:]}
	entry := &bridge.AuthEntry{}
	var network, previous, body *recordWireField
	if err := wire.walk(0, source.Size(), true, func(field *recordWireField) error {
		switch field.wireType {
		case protowire.BytesType:
			switch field.number {
			case 1:
				network = field
			case 3:
				previous = field
			case 6:
				body = field
			}
		case protowire.VarintType:
			switch field.number {
			case configAuthEntryPositionField:
				entry.N = field.varint
			case 4:
				entry.Kind = uint32(field.varint)
			case 5:
				entry.TimeMs = int64(field.varint)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var err error
	if network.byteCount() == int64(len(Id{})) {
		if entry.NetworkId, err = readStorageJoinField(reader, network); err != nil {
			return nil, err
		}
	}
	if previous.byteCount() == sha256.Size {
		if entry.PrevChain, err = readStorageJoinField(reader, previous); err != nil {
			return nil, err
		}
	}
	result := &storageJoinWireEntry{AuthEntry: entry}
	if body.byteCount() != 0 {
		result.body = BlobSection(source, body.value, body.byteCount())
	}
	return result, nil
}

// Loads the selected body span into the entry when replay needs it.
func (self *storageJoinWireEntry) loadBody() error {
	if self.body == nil {
		return nil
	}
	reader := NewBlobReader(self.body)
	defer reader.Close()
	var err error
	self.Body, err = readStorageJoinWireBytes(reader, 0, self.body.Size())
	return err
}

// The private join hashes every byte of Signed Genesis separately. The
// ordinary Genesis verifier requires the owner's signer ID and no key ID.
// Keep the final correctly typed spans until the whole envelope is framed.
func readStorageJoinSignedGenesis(source BlobSource) (*bridge.Signed, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	window := blobTakeChunk()
	defer blobGiveChunk(window)
	wire := &recordWireReader{source: reader, window: window[:]}
	signed := &bridge.Signed{}
	var body, signer, keyId, signature, publicKey *recordWireField
	var evidenceHasKeyId bool
	if err := wire.walk(0, source.Size(), true, func(field *recordWireField) error {
		if field.wireType == protowire.VarintType && field.number == 6 {
			signed.Type = uint32(field.varint)
		}
		if field.wireType != protowire.BytesType {
			return nil
		}
		switch field.number {
		case 1:
			body = field
		case 2:
			signer = field
		case 3:
			keyId = field
		case 4:
			signature = field
		case 5:
			if signed.Webauthn == nil {
				signed.Webauthn = &bridge.WebAuthnEvidence{}
			}
			// Embedded messages merge across occurrences. For a signing
			// key, VerifySigned only checks evidence's key ID is present.
			return wire.walk(field.value, field.end, true, func(evidence *recordWireField) error {
				if evidence.wireType == protowire.BytesType && evidence.number == 3 {
					evidenceHasKeyId = evidence.byteCount() != 0
				}
				return nil
			})
		case 7:
			publicKey = field
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_GENESIS) || signature.byteCount() != bridge.SigningSignatureByteCount ||
		signer.byteCount() != int64(len(Id{})) || keyId.byteCount() != 0 {
		return nil, ErrConfigEntryMalformed
	}
	var err error
	if signed.SignerId, err = readStorageJoinField(reader, signer); err != nil {
		return nil, err
	}
	if signed.Signature, err = readStorageJoinField(reader, signature); err != nil {
		return nil, err
	}
	if bridge.SignedKeyAlgSigning == bridge.SignedKeyAlgDouble && publicKey.byteCount() != 0 {
		if publicKey.byteCount() != bridge.SigningPublicKeyByteCount {
			return nil, ErrConfigEntryMalformed
		}
		if signed.PublicKey, err = readStorageJoinField(reader, publicKey); err != nil {
			return nil, err
		}
	}
	if evidenceHasKeyId {
		// Genesis uses its owner's signing key. Ed25519 and Double
		// verification distinguish a countersignature only by whether
		// the evidence has a nonempty key_id.
		signed.Webauthn.KeyId = []byte{1}
	}
	if signed.Body, err = readStorageJoinField(reader, body); err != nil {
		return nil, err
	}
	return signed, nil
}

// Reads a field's payload, returning nil for an absent or empty field.
func readStorageJoinField(reader *BlobReader, field *recordWireField) ([]byte, error) {
	if field.byteCount() == 0 {
		return nil, nil
	}
	return readStorageJoinWireBytes(reader, field.value, field.byteCount())
}

// Copies the requested byte range and reports a short read.
func readStorageJoinWireBytes(reader io.ReaderAt, offset int64, size int64) ([]byte, error) {
	if int64(int(size)) != size {
		return nil, ErrBlobTooLarge
	}
	value := make([]byte, size)
	if err := recordReadFull(reader, value, offset); err != nil {
		return nil, err
	}
	return value, nil
}
