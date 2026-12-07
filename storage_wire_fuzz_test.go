//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The store socket's wire under fuzz (FuzzStoreOpen): whatever a dialer sends first, the holder's StoreOpen read takes
// version 1 kinds 1 and 2 alone, as the header WriteStoreOpenHeader writes, and whatever a Find hands a dialer as an
// evs/store claim, checkSocketStoreClaim passes it only for evs/store under the holder's mark and store_genesis with
// the protocol evs-store. Neither panics.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func FuzzStoreOpen(f *testing.F) {
	claim := func(name string, appMode string, storeGenesis []byte) []byte {
		body, _ := proto.Marshal(&protocol.SocketRegistrationClaim{Name: name, Protocol: SocketStoreProtocol, AppMode: appMode, StoreGenesis: storeGenesis})
		signed, _ := proto.Marshal(&bridge.Signed{Body: body})
		return signed
	}
	genesis := bytes.Repeat([]byte{0x5a}, 32)
	for _, seed := range []struct {
		header []byte
		claim  []byte
	}{
		{header: []byte{1, 1}, claim: claim(SocketStoreName, SocketStoreAppModeIsland, genesis)},
		{header: []byte{1, 2}, claim: claim(SocketStoreName, SocketStoreAppModeNetwork, genesis)},
		{header: []byte{1, 3}, claim: claim("smtp/25/mx", SocketStoreAppModeIsland, genesis)},
		{header: []byte{0, 1}, claim: claim(SocketStoreName, SocketStoreAppModeIsland, genesis[:31])},
		{header: []byte{1}, claim: []byte{0xff}},
		{header: nil, claim: nil},
	} {
		f.Add(seed.header, seed.claim)
	}
	holder := &StorageHolder{SidecarId: testSocketId("holder"), Mark: SocketStoreAppModeIsland, StoreGenesis: genesis}
	f.Fuzz(func(t *testing.T, header []byte, claimBytes []byte) {
		kind, err := ReadStoreOpen(bytes.NewReader(header))
		switch {
		case len(header) < 2:
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%x: %v", header, err)
			}
		case header[0] == 1 && (header[1] == 1 || header[1] == 2):
			var written bytes.Buffer
			if err != nil || WriteStoreOpenHeader(&written, kind) != nil || !bytes.Equal(written.Bytes(), header[:2]) {
				t.Fatalf("%x read as %v, %v", header, kind, err)
			}
		default:
			if !errors.Is(err, ErrStoreOpenInvalid) {
				t.Fatalf("%x: %v", header, err)
			}
		}
		if checkSocketStoreClaim(claimBytes, holder) != nil {
			return
		}
		signed := &bridge.Signed{}
		parsed := &protocol.SocketRegistrationClaim{}
		if proto.Unmarshal(claimBytes, signed) != nil || proto.Unmarshal(signed.GetBody(), parsed) != nil ||
			parsed.GetName() != SocketStoreName || parsed.GetAppMode() != holder.Mark ||
			!bytes.Equal(parsed.GetStoreGenesis(), genesis) || parsed.GetProtocol() != SocketStoreProtocol {
			t.Fatalf("a claim passed: %v", parsed)
		}
	})
}
