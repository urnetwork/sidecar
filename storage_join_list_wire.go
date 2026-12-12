//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The service's accepted cursor width in socketsservice/list.go.
const storageJoinListCursorByteCount = 256

// Reads the sockets page with the existing service token and response limit.
func (self *SidecarApi) storageJoinListPage(ctx context.Context, args *SocketListenersArgs, store SidecarStore) (*Blob, error) {
	var body *Blob
	err := self.sendSocketsJson(ctx, &sidecarApiRequest{
		route:     socketListenersRoute,
		operation: "socket_listeners",
		method:    "POST",
		url:       self.settings.SocketsUrl + "/socket/listeners",
		readReply: func(reader io.Reader, limit int64) error {
			var err error
			body, err = CopyToBlob(store, NewBlobBudget(0), reader, limit)
			return err
		},
	}, args, nil)
	return body, err
}

// Reads the newest identity history from the same endpoint used by the public listener list.
func (self *SidecarApi) storageJoinListIdentity(ctx context.Context, sidecarId Id, store SidecarStore) (*Blob, error) {
	const route = "GET /sidecar/identity/<sidecar_id>"
	if sidecarId == (Id{}) {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	var body *Blob
	_, err := self.send(ctx, &sidecarApiRequest{
		route:     route,
		operation: "identity",
		method:    "GET",
		url:       self.settings.ApiUrl + "/sidecar/identity/" + sidecarId.String(),
		bearer:    true,
		readReply: func(reader io.Reader, limit int64) error {
			var err error
			body, err = CopyToBlob(store, NewBlobBudget(0), reader, limit)
			return err
		},
	})
	return body, err
}

// Locates values in a sealed reply while the JSON reader validates them in order.
type storageJoinListWire struct {
	source BlobSource
	input  *BlobReader
	*bridge.ConfigLogJSONReader
}

// Opens an independent reader over a full reply or one of its fields.
func openStorageJoinListWire(source BlobSource) *storageJoinListWire {
	input := NewBlobReader(source)
	return &storageJoinListWire{source: source, input: input, ConfigLogJSONReader: bridge.NewConfigLogJSONReader(input)}
}

// Yields the byte span of a value after read has consumed it.
func (self *storageJoinListWire) section(read func() error) (BlobSource, error) {
	start := self.input.offset - int64(self.Buffered())
	if err := read(); err != nil {
		return nil, err
	}
	end := self.input.offset - int64(self.Buffered())
	return BlobSection(self.source, start, end-start), nil
}

// Match encoding/json's case folding, including escaped field names. Repeated
// lists must not inherit fields from earlier entries or clear a refusal. Track
// only recognized fields so unknown extensions cannot grow the seen set.
func (self *storageJoinListWire) readFields(names []string, visit func(string) error) error {
	var width int
	for _, name := range names {
		width = max(width, len(name))
	}
	var seen uint64
	return self.ReadObjectFields(width*utf8.UTFMax, func(field string) error {
		for i, name := range names {
			if strings.EqualFold(field, name) {
				if seen&(1<<i) != 0 {
					return ErrSidecarApiReply
				}
				seen |= 1 << i
				return visit(name)
			}
		}
		return self.SkipValue()
	})
}

// Accept UTF-8 and JSON escapes as the public API does. A byte can expand
// to six bytes (a Unicode escape) in the quoted JSON.
func (self *storageJoinListWire) readText(dst *string, limit int) error {
	absent, err := self.ReadNull()
	if err != nil || absent {
		return err
	}
	start := self.input.offset - int64(self.Buffered())
	if err := self.SkipValue(); err != nil {
		return err
	}
	size := self.input.offset - int64(self.Buffered()) - start
	if size < 2 || size-2 > 6*int64(limit) {
		return ErrSidecarApiReply
	}
	raw := make([]byte, size)
	if _, err := self.input.ReadAt(raw, start); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil || len(*dst) > limit {
		return ErrSidecarApiReply
	}
	return nil
}

// Uses the field's existing ID codec on the fixed-size quoted UUID.
func (self *storageJoinListWire) readID(dst any) error {
	absent, err := self.ReadNull()
	if err != nil {
		return err
	}
	if absent {
		return json.Unmarshal([]byte("null"), dst)
	}
	const uuidJSONByteCount = 38
	raw, err := self.Peek(uuidJSONByteCount)
	if err != nil || json.Unmarshal(raw, dst) != nil {
		return ErrSidecarApiReply
	}
	_, err = self.Discard(uuidJSONByteCount)
	return err
}

// Reads a nullable bytes field, consuming oversized values and leaving them unverified.
func (self *storageJoinListWire) readBytes(limit int) ([]byte, bool, error) {
	if absent, err := self.ReadNull(); absent || err != nil {
		return nil, false, err
	}
	first, err := self.Peek(1)
	if err != nil {
		return nil, false, err
	}
	if first[0] == '[' {
		// encoding/json accepts both base64 and an array of octets for []byte.
		var data []byte
		var oversized bool
		err := self.ReadArray(func() error {
			absent, err := self.ReadNull()
			var value uint64
			if err == nil && !absent {
				value, err = self.ReadUint64()
			}
			if err != nil || value > math.MaxUint8 {
				return ErrSidecarApiReply
			}
			if len(data) < limit {
				data = append(data, byte(value))
			} else {
				oversized = true
			}
			return nil
		})
		if oversized {
			data = nil
		}
		return data, oversized, err
	}
	value, err := self.ReadBase64()
	if err != nil {
		return nil, false, err
	}
	readLimit := int64(limit)
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(value, readLimit))
	if err == nil && len(data) > limit {
		_, err = io.Copy(io.Discard, value)
		return nil, true, err
	}
	return data, false, err
}

// Reads a nullable flag used to tell a live holder from an offline or draining registration.
func (self *storageJoinListWire) readFlag(dst *bool) error {
	absent, err := self.ReadNull()
	if err == nil && !absent {
		*dst, err = self.ReadBool()
	}
	return err
}

// Keeps the selected array's original span and the service's continuation or refusal.
type storageJoinListenerPage struct {
	entries BlobSource
	cursor  string
	refusal *SocketError
}

// Validates the whole page before any identity lookup. The selected array can then be visited in order.
func readStorageJoinListenerPage(source BlobSource, format *SocketFormatSettings) (*storageJoinListenerPage, error) {
	wire := openStorageJoinListWire(source)
	defer wire.input.Close()
	page := &storageJoinListenerPage{}
	err := wire.readFields([]string{"listeners", "cursor", "error"}, func(field string) error {
		switch field {
		case "listeners":
			if absent, err := wire.ReadNull(); absent || err != nil {
				page.entries = nil
				return err
			}
			var err error
			page.entries, err = wire.section(func() error {
				return wire.ReadArray(func() error {
					_, err := readStorageJoinListener(wire, format)
					return err
				})
			})
			return err
		case "cursor":
			return wire.readText(&page.cursor, storageJoinListCursorByteCount)
		case "error":
			var err error
			page.refusal, err = readStorageJoinListRefusal(wire)
			return err
		default:
			return wire.SkipValue()
		}
	})
	if err == nil {
		err = wire.End()
	}
	if err != nil || (page.entries == nil && page.refusal == nil) {
		return nil, ErrSidecarApiReply
	}
	return page, nil
}

// Reads a structured 200 refusal using the socket code and retry delay.
func readStorageJoinListRefusal(wire *storageJoinListWire) (*SocketError, error) {
	if absent, err := wire.ReadNull(); absent || err != nil {
		return nil, err
	}
	refusal := &SocketError{}
	err := wire.readFields([]string{"code", "retry_after_ms"}, func(field string) error {
		switch field {
		case "code":
			code := string(refusal.Code)
			err := wire.readText(&code, sidecarApiMaxCodeByteCount)
			refusal.Code = SocketErrorCode(code)
			return err
		case "retry_after_ms":
			if absent, err := wire.ReadNull(); absent || err != nil {
				return err
			}
			value, err := wire.ReadUint64()
			if err != nil || math.MaxUint32 < value {
				return ErrSidecarApiReply
			}
			refusal.RetryAfterMs = uint32(value)
			return nil
		default:
			return wire.SkipValue()
		}
	})
	return refusal, err
}

// Reads only the registration fields required for binding verification and holder selection.
func readStorageJoinListener(wire *storageJoinListWire, format *SocketFormatSettings) (*SocketListenersEntry, error) {
	if absent, err := wire.ReadNull(); absent || err != nil {
		return nil, err
	}
	entry := &SocketListenersEntry{}
	var oversizedGenesis bool
	fields := []string{
		"listener_client_id", "sidecar_id", "listen_id", "protocol", "app_mode", "store_genesis",
		"claim", "serving", "draining", "version", "alpn",
	}
	err := wire.readFields(fields, func(field string) (err error) {
		switch field {
		case "listener_client_id":
			err = wire.readID(&entry.ListenerClientId)
		case "sidecar_id":
			err = wire.readID(&entry.SidecarId)
		case "listen_id":
			err = wire.readID(&entry.ListenId)
		case "protocol":
			err = wire.readText(&entry.Protocol, format.ProtocolMaxByteCount)
		case "app_mode":
			err = wire.readText(&entry.AppMode, format.AppModeMaxByteCount)
		case "store_genesis":
			entry.StoreGenesis, oversizedGenesis, err = wire.readBytes(format.StoreGenesisByteCount)
		case "claim":
			entry.Claim, _, err = wire.readBytes(format.ClaimMaxByteCount)
		case "serving":
			err = wire.readFlag(&entry.Serving)
		case "draining":
			err = wire.readFlag(&entry.Draining)
		case "version":
			if absent, err := wire.ReadNull(); absent || err != nil {
				return err
			}
			// The public wire takes a signed int, though discovery ignores it.
			limit := uint64(math.MaxInt)
			if first, err := wire.Peek(1); err != nil {
				return err
			} else if first[0] == '-' {
				wire.Discard(1)
				if digit, err := wire.Peek(1); err != nil || digit[0] < '0' || digit[0] > '9' {
					return ErrSidecarApiReply
				}
				limit++
			}
			version, err := wire.ReadUint64()
			if err != nil || limit < version {
				return ErrSidecarApiReply
			}
		case "alpn":
			err = wire.ReadArray(wire.skipText)
		default:
			err = wire.SkipValue()
		}
		return err
	})
	if oversizedGenesis {
		entry.Claim = nil
	}
	return entry, err
}

// Validates an unused nullable string without storing its value.
func (self *storageJoinListWire) skipText() error {
	if absent, err := self.ReadNull(); absent || err != nil {
		return err
	}
	first, err := self.Peek(1)
	if err != nil || first[0] != '"' {
		return ErrSidecarApiReply
	}
	return self.SkipValue()
}
