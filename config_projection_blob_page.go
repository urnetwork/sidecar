//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const configProjectionIndexByteCount = 16 + sha256.Size

// A sealed projection holds a received page in sealed scratch storage.
// Its sources stay open until Close. Verify the signed chain and decide
// custody before using the page to authorize anything.
type ConfigProjectionBlobPage struct {
	Tip             *bridge.AuthPin
	More            bool
	HostedAuthority *ConfigProjectionHostedAuthority

	content *Blob
	index   *Blob
	genesis configProjectionIndexSpan
	entries configProjectionIndexSpan
	rows    configProjectionIndexSpan
}

// The adoption proof is the hosted projection's wire receipt.
// The caller checks the migration and stopped pin against its own proof.
type ConfigProjectionHostedAuthority struct {
	MigrationId Id
	Stopped     *bridge.AuthPin
}

// A consecutive group of fixed-width records in the sealed page index.
type configProjectionIndexSpan struct {
	start int64
	count int
}

// Reads one JSON projection. It applies the
// caller's existing wire limit and seals bodies and their offset index as
// they arrive. A truncated or refused reply discards its scratch writes.
func DecodeConfigProjectionBlobs(input io.Reader, store SidecarStore, maxReplyBytes int64) (*ConfigProjectionBlobPage, error) {
	if store == nil {
		return nil, ErrSidecarApiArgs
	}
	page := &ConfigProjectionBlobPage{}
	budget := NewBlobBudget(0)
	content, index := NewBlobWriter(store, budget), NewBlobWriter(store, budget)
	defer content.Abort()
	defer index.Abort()
	var contentOffset, indexOffset int64
	readField := func(field string, wire *bridge.ConfigLogJSONReader) error {
		var span *configProjectionIndexSpan
		limit := maxReplyBytes
		switch field {
		case "genesis":
			span = &page.genesis
		case "entries":
			span = &page.entries
		case "rows":
			span = &page.rows
			limit = configRowsMaxByteCount
		}
		span.start = indexOffset
		readValue := func() error {
			value, _, err := readConfigProjectionValue(wire, false, nil)
			if err != nil {
				return err
			}
			size, err := appendConfigProjectionValue(content, index, contentOffset, value, limit)
			if err != nil {
				return err
			}
			span.count++
			indexOffset += configProjectionIndexByteCount
			contentOffset += size
			return nil
		}
		if field == "genesis" {
			return readValue()
		}
		return wire.ReadArray(readValue)
	}
	err := readConfigProjectionWire(input, maxReplyBytes, page, true, readField)
	if err != nil {
		return nil, err
	}
	page.content, err = content.Blob()
	if err != nil {
		return nil, err
	}
	page.index, err = index.Blob()
	if err != nil {
		return nil, errors.Join(err, page.content.Close())
	}
	return page, nil
}

// readConfigProjectionWire applies the route's existing wire limit. Its
// consumer reads each body field completely before the next field.
func readConfigProjectionWire(input io.Reader, maxReplyBytes int64, page *ConfigProjectionBlobPage, hosted bool,
	readBodies func(string, *bridge.ConfigLogJSONReader) error) error {
	if maxReplyBytes <= 0 {
		return ErrSidecarApiArgs
	}
	wireLimit := maxReplyBytes
	if wireLimit < math.MaxInt64 {
		wireLimit++
	}
	limited := &io.LimitedReader{R: input, N: wireLimit}
	wire := bridge.NewConfigLogJSONReader(limited)
	readObject := wire.ReadObject
	if !hosted {
		readObject = wire.ReadObjectFields
	}
	var err error
	rootNull := false
	if !hosted {
		rootNull, err = wire.ReadNull()
	}
	if err == nil && !rootNull {
		err = readObject(len("hosted_authority"), func(field string) error {
			if !hosted {
				field = configProjectionLocalField(field, "genesis", "entries", "rows", "tip", "more")
			}
			var err error
			switch field {
			case "genesis", "entries", "rows":
				return readBodies(field, wire)
			case "tip":
				if hosted {
					page.Tip, err = readConfigProjectionBlobPin(wire)
				} else {
					page.Tip, err = readConfigProjectionLocalPin(wire, page.Tip)
				}
			case "more":
				if !hosted {
					if absent, err := wire.ReadNull(); err != nil || absent {
						return err
					}
				}
				page.More, err = wire.ReadBool()
			case "hosted_authority":
				if hosted {
					page.HostedAuthority, err = readConfigProjectionHostedAuthority(wire)
				} else {
					err = wire.SkipValue()
				}
			default:
				if hosted {
					err = bridge.ErrConfigLogJSON
				} else {
					err = wire.SkipValue()
				}
			}
			return err
		})
	}
	if err == nil {
		err = wire.End()
	}
	if maxReplyBytes < wireLimit-limited.N {
		return ErrBlobTooLarge
	}
	if err == nil && page.Tip != nil && !validConfigProjectionWirePin(page.Tip) {
		return bridge.ErrConfigLogJSON
	}
	return err
}

// Writes one value and indexes its exact length, location and digest.
func appendConfigProjectionValue(content, index *BlobWriter, offset int64, value io.Reader, limit int64) (int64, error) {
	digest := sha256.New()
	size, err := copyConfigProjectionValue(io.MultiWriter(content, digest), value, limit)
	if err != nil {
		return 0, err
	}
	var record [configProjectionIndexByteCount]byte
	binary.BigEndian.PutUint64(record[:8], uint64(offset))
	binary.BigEndian.PutUint64(record[8:16], uint64(size))
	copy(record[16:], digest.Sum(nil))
	_, err = index.Write(record[:])
	return size, err
}

// A complete wire pin carries a nonzero position and a chain digest.
func validConfigProjectionWirePin(pin *bridge.AuthPin) bool {
	return pin.GetVersion() != 0 && len(pin.GetChain()) == sha256.Size
}

// Reads a strict hosted pin, allowing null only for an absent pin.
func readConfigProjectionBlobPin(wire *bridge.ConfigLogJSONReader) (*bridge.AuthPin, error) {
	if absent, err := wire.ReadNull(); err != nil || absent {
		return nil, err
	}
	pin := &bridge.AuthPin{}
	err := wire.ReadObject(len("chain"), func(field string) error {
		var err error
		switch field {
		case "n":
			pin.Version, err = wire.ReadUint64()
		case "chain":
			pin.Chain, err = wire.ReadBytes(sha256.Size)
		default:
			err = bridge.ErrConfigLogJSON
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if !validConfigProjectionWirePin(pin) {
		return nil, bridge.ErrConfigLogJSON
	}
	return pin, nil
}

// Requires the migration and stopped pin of a hosted receipt.
func readConfigProjectionHostedAuthority(wire *bridge.ConfigLogJSONReader) (*ConfigProjectionHostedAuthority, error) {
	if absent, err := wire.ReadNull(); err != nil || absent {
		return nil, err
	}
	receipt := &ConfigProjectionHostedAuthority{}
	err := wire.ReadObject(len("migration_id"), func(field string) error {
		var err error
		switch field {
		case "migration_id":
			var id string
			id, err = wire.ReadString(len(Id{}.String()))
			if err == nil {
				receipt.MigrationId, err = ParseId(id)
			}
		case "stopped":
			receipt.Stopped, err = readConfigProjectionBlobPin(wire)
		default:
			err = bridge.ErrConfigLogJSON
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if receipt.MigrationId == (Id{}) || receipt.Stopped == nil {
		return nil, bridge.ErrConfigLogJSON
	}
	return receipt, nil
}

// The page's signed genesis, or nil for a continuation.
func (self *ConfigProjectionBlobPage) Genesis() (BlobSource, error) {
	if self.genesis.count == 0 {
		return nil, nil
	}
	body, err := self.entryFromSpan(self.genesis, 0)
	if err != nil || body.Size() == 0 {
		return nil, err
	}
	return body, nil
}

// How many entries this page carries.
func (self *ConfigProjectionBlobPage) EntryCount() int {
	return self.entries.count
}

// Opens the entry at a zero-based page position.
func (self *ConfigProjectionBlobPage) Entry(i int) (BlobSource, error) {
	return self.entryFromSpan(self.entries, i)
}

// Looks up one indexed value without reading its neighbors.
func (self *ConfigProjectionBlobPage) entryFromSpan(span configProjectionIndexSpan, i int) (BlobSource, error) {
	if i < 0 || span.count <= i {
		return nil, io.EOF
	}
	var record [configProjectionIndexByteCount]byte
	if err := recordReadFull(self.index, record[:], span.start+int64(i)*configProjectionIndexByteCount); err != nil {
		return nil, err
	}
	return configProjectionSection(self.content, &record)
}

// Opens a base's exact bytes by the digest of the received object.
func (self *ConfigProjectionBlobPage) OpenRows(digest [sha256.Size]byte) (BlobSource, error) {
	if self.rows.count == 0 {
		return nil, ErrConfigRowsUnavailable
	}
	reader := self.index.Reader()
	defer reader.Close()
	var record [configProjectionIndexByteCount]byte
	for i := range self.rows.count {
		at := self.rows.start + int64(i)*configProjectionIndexByteCount
		if err := recordReadFull(reader, record[:], at); err != nil {
			return nil, err
		}
		if [sha256.Size]byte(record[16:]) == digest {
			return configProjectionSection(self.content, &record)
		}
	}
	return nil, ErrConfigRowsUnavailable
}

// Checks both bounds before exposing a view of the sealed content.
func configProjectionSection(content BlobSource, record *[configProjectionIndexByteCount]byte) (BlobSource, error) {
	offset := int64(binary.BigEndian.Uint64(record[:8]))
	size := int64(binary.BigEndian.Uint64(record[8:16]))
	if offset < 0 || size < 0 || content.Size() < offset || content.Size()-offset < size {
		return nil, io.ErrUnexpectedEOF
	}
	return BlobSection(content, offset, size), nil
}

// Releases the page after every borrowed view is finished.
func (self *ConfigProjectionBlobPage) Close() error {
	return closeConfigProjectionBlobs(self.content, self.index)
}

// Attempts both removals and preserves errors from either.
func closeConfigProjectionBlobs(content, index *Blob) error {
	var contentErr, indexErr error
	if index != nil {
		indexErr = index.Close()
	}
	if content != nil {
		contentErr = content.Close()
	}
	return errors.Join(indexErr, contentErr)
}
