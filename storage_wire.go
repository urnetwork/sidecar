//go:build !sidecar_http && !ios_extension

// The store socket's wire as both ends of evs/store check it (§9.9; D-SOCK-17; storage-plan-wire-numbers): the holder
// a dialer expects, and the claim a holder's registration carries, which names evs/store with the protocol evs-store,
// the store's mark in app_mode and its Genesis digest in store_genesis. The StoreOpen header a stream opens with is
// storage_stream.go's to read; the dialer's half is here (storeOpenEarlyData, which the dial sends in its OPEN's early
// data, and WriteStoreOpenHeader), on every leg that dials, since D-SOCK-18's page Worker will dial too.
//
// Nothing here logs a name or a digest (I-13).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store's Genesis digest: a SHA-256 (SocketFormatSettings.StoreGenesisByteCount).
const socketStoreGenesisByteCount = sha256.Size

// A holder a dial names, or a claim that does not match it.
var ErrStorageHolderInvalid = errors.New("storage holder invalid")

// The holder of a store a device dials over evs/store: its sidecar, from the store's verified config, an agent's auth
// key bundle or, before admission, the listeners list's entry checked against its claim; the mark it must listen
// under; and the store's Genesis digest, which its claim must cover.
type StorageHolder struct {
	SidecarId Id
	// SocketStoreAppModeNetwork or SocketStoreAppModeIsland.
	Mark string
	// The SHA-256 of the store's Signed Genesis.
	StoreGenesis []byte
}

// A copy sharing nothing.
func (self *StorageHolder) clone() *StorageHolder {
	copied := *self
	copied.StoreGenesis = slices.Clone(self.StoreGenesis)
	return &copied
}

// Whether the holder is one a dial can name: a sidecar, a mark and a digest.
func (self *StorageHolder) check() error {
	if self == nil || self.SidecarId == (Id{}) {
		return fmt.Errorf("%w: no sidecar", ErrStorageHolderInvalid)
	}
	return checkSocketStoreMark(self.Mark, self.StoreGenesis)
}

// Whether mark and storeGenesis are a store's: network or island, and a SHA-256.
func checkSocketStoreMark(mark string, storeGenesis []byte) error {
	switch {
	case mark != SocketStoreAppModeNetwork && mark != SocketStoreAppModeIsland:
		return fmt.Errorf("%w: a mark is network or island", ErrStorageHolderInvalid)
	case len(storeGenesis) != socketStoreGenesisByteCount:
		return fmt.Errorf("%w: a store genesis is a SHA-256", ErrStorageHolderInvalid)
	}
	return nil
}

// Whether claimBytes, a registration's claim already verified under its listener's key (checkSocketClaim), names
// evs/store under holder's mark and Genesis digest with the protocol evs-store.
func checkSocketStoreClaim(claimBytes []byte, holder *StorageHolder) error {
	if err := holder.check(); err != nil {
		return err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(claimBytes, signed); err != nil {
		return fmt.Errorf("%w: %w", ErrStorageHolderInvalid, err)
	}
	claim := &protocol.SocketRegistrationClaim{}
	if err := proto.Unmarshal(signed.GetBody(), claim); err != nil {
		return fmt.Errorf("%w: %w", ErrStorageHolderInvalid, err)
	}
	switch {
	case claim.GetName() != SocketStoreName || len(claim.GetNameToken()) != 0:
		return fmt.Errorf("%w: a claim to another name", ErrStorageHolderInvalid)
	case claim.GetProtocol() != SocketStoreProtocol:
		return fmt.Errorf("%w: a claim to another protocol", ErrStorageHolderInvalid)
	case claim.GetAppMode() != holder.Mark:
		return fmt.Errorf("%w: a claim under another mark", ErrStorageHolderInvalid)
	case !bytes.Equal(claim.GetStoreGenesis(), holder.StoreGenesis):
		return fmt.Errorf("%w: a claim to another store", ErrStorageHolderInvalid)
	}
	return nil
}

// The StoreOpen header opening a stream of kind (version 1), which a dial of evs/store sends as its OPEN's early data
// (§9.9's header row), or an error for a kind that is neither http nor hints.
func storeOpenEarlyData(kind protocol.StoreOpenKind) ([]byte, error) {
	if kind != protocol.StoreOpenKind_STORE_OPEN_HTTP && kind != protocol.StoreOpenKind_STORE_OPEN_HINTS {
		return nil, fmt.Errorf("store open: kind %d is neither http nor hints", kind)
	}
	return []byte{storeOpenWireVersion, byte(kind)}, nil
}

// Writes the StoreOpen header opening a stream of kind (version 1) to writer: storeOpenEarlyData's bytes, for a stream
// that carries them in its first write rather than in its OPEN.
func WriteStoreOpenHeader(writer io.Writer, kind protocol.StoreOpenKind) error {
	header, err := storeOpenEarlyData(kind)
	if err != nil {
		return err
	}
	_, err = writer.Write(header)
	return err
}

// The StoreOpen header's version, as storage_stream.go's StoreOpenVersion, on every leg that dials.
const storeOpenWireVersion = 1
