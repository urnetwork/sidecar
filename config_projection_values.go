// Local config projections and sealed authlog documents carry the same
// byte arrays and pins. Keep the shared decoder available on every leg.
// A zero memory budget makes completed chunks reopenable during a parse.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Opens a quoted byte string or a local numeric array, preserving prior slots.
func readConfigProjectionValue(wire *bridge.ConfigLogJSONReader, local bool, previous io.ReaderAt) (io.Reader, bool, error) {
	if absent, err := wire.ReadNull(); err != nil || absent {
		return http.NoBody, false, err
	}
	if local {
		if value, numeric, err := wire.ReadByteArray(previous); numeric || err != nil {
			return value, numeric, err
		}
	}
	value, err := wire.ReadBase64()
	return value, false, err
}

// Copies one decoded value, detecting even one byte past its wire limit.
func copyConfigProjectionValue(destination io.Writer, value io.Reader, limit int64) (int64, error) {
	if limit < math.MaxInt64 {
		value = io.LimitReader(value, limit+1)
	}
	size, err := io.Copy(destination, value)
	if err == nil && limit < size {
		err = ErrBlobTooLarge
	}
	return size, err
}

// Matches a local field name with the case folding of the previous decoder.
func configProjectionLocalField(field string, names ...string) string {
	for _, name := range names {
		if strings.EqualFold(field, name) {
			return name
		}
	}
	return field
}

// Keep the existing local route decoder's JSON behavior for merged pin
// objects and additive fields. Only the complete pin is used as a proof.
func readConfigProjectionLocalPin(wire *bridge.ConfigLogJSONReader, pin *bridge.AuthPin) (*bridge.AuthPin, error) {
	if absent, err := wire.ReadNull(); err != nil || absent {
		return nil, err
	}
	if pin == nil {
		pin = &bridge.AuthPin{}
	}
	err := wire.ReadObjectFields(len("chain"), func(field string) error {
		var err error
		switch configProjectionLocalField(field, "n", "chain") {
		case "n":
			if absent, err := wire.ReadNull(); err != nil || absent {
				return err
			}
			pin.Version, err = wire.ReadUint64()
		case "chain":
			previous := pin.Chain[:cap(pin.Chain)]
			value, numeric, err := readConfigProjectionValue(wire, true, bytes.NewReader(previous))
			if err != nil {
				return err
			}
			var chain [sha256.Size + 1]byte
			size, err := io.ReadFull(value, chain[:])
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
			if _, err := io.Copy(io.Discard, value); err != nil {
				return err
			}
			pin.Chain = nil
			if 0 < size {
				if numeric && size < len(previous) {
					copy(chain[size:], previous[size:])
				}
				pin.Chain = chain[:size]
			}
		default:
			return wire.SkipValue()
		}
		return err
	})
	return pin, err
}

// The sealed byte values, array slots and inherited prefixes of one document.
type localConfigProjection struct {
	values *configProjectionAppendBlob
	slots  *configProjectionAppendBlob
	index  *configProjectionAppendBlob
	limit  int64

	genesis configProjectionSpan
	entries configProjectionSpan
	rows    configProjectionSpan
}

// Appends a value and links any suffix retained by a numeric update.
func (self *localConfigProjection) readValue(wire *bridge.ConfigLogJSONReader, prior configProjectionSpan) (configProjectionSpan, error) {
	previous := newConfigProjectionExtentReader(self.values, self.index, prior)
	value, numeric, err := readConfigProjectionValue(wire, true, previous)
	if err != nil {
		return configProjectionSpan{}, err
	}
	offset := self.values.Size()
	size, err := copyConfigProjectionValue(self.values.writer, value, self.limit)
	if err != nil {
		return configProjectionSpan{}, err
	}
	if !numeric {
		prior = configProjectionSpan{}
	}
	return self.index.replacePrefix(prior, offset, size)
}

// Reads a repeated byte array while retaining each slot's prior value.
func (self *localConfigProjection) readList(wire *bridge.ConfigLogJSONReader, prior configProjectionSpan) (configProjectionSpan, error) {
	previous := newConfigProjectionExtentReader(self.slots, self.index, prior)
	offset := self.slots.Size()
	if err := wire.ReadArray(func() error {
		at := self.slots.Size() - offset
		old, err := readConfigProjectionSpan(previous, at)
		if err != nil {
			return err
		}
		value, err := self.readValue(wire, old)
		if err != nil {
			return err
		}
		return value.write(self.slots.writer)
	}); err != nil {
		return configProjectionSpan{}, err
	}
	return self.index.replacePrefix(prior, offset, self.slots.Size()-offset)
}

// Creates the three private streams for decoding and replay.
func newLocalConfigProjection(store SidecarStore, limit int64) *localConfigProjection {
	budget := NewBlobBudget(0)
	return &localConfigProjection{
		values: newConfigProjectionAppendBlob(store, budget),
		slots:  newConfigProjectionAppendBlob(store, budget),
		index:  newConfigProjectionAppendBlob(store, budget),
		limit:  limit,
	}
}

// Drops every temporary chunk, including on an incomplete document.
func (self *localConfigProjection) close() {
	self.values.close()
	self.slots.close()
	self.index.close()
}
