// Sign's two storage statements (owner decision 816; §6.11): a merged repo's EvsMoved, purpose evs-moved, and a store
// export's manifest, purpose store-export, each by the identity key under its own purpose alone.

package sidecar

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The identity key signs an EvsMoved and a manifest under their purposes, each verifying under the identity key as
// itself, and refuses either under another statement's purpose, an evs-reseed's included, whose signer an EvsMoved's
// shares, so neither stands for the other.
func TestSignStorageStatements(t *testing.T) {
	sidecar, _, keys := newIdentityTestSidecar(t)
	moved, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsMoved{
		RepoId:              testStorageSignBytes(0x01, 16),
		RefId:               testStorageSignBytes(0x02, 16),
		Version:             12,
		Chain:               testStorageSignBytes(0x03, 32),
		MigrationId:         testStorageSignBytes(0x04, 16),
		SourceGenesisSha256: testStorageSignBytes(0x05, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsStoreManifest{
		Format:        1,
		NetworkId:     testStorageSignBytes(0x06, 16),
		GenesisSha256: testStorageSignBytes(0x07, 32),
		ExportId:      testStorageSignBytes(0x08, 16),
		ObjectsSha256: testStorageSignBytes(0x09, 32),
		ObjectCount:   3,
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		purpose    string
		signedType bridge.SignedType
		body       []byte
	}{
		{purpose: "evs-moved", signedType: bridge.SignedType_SIGNED_EVS_MOVED, body: moved},
		{purpose: "store-export", signedType: bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body: manifest},
	}
	for _, c := range cases {
		if purpose, ok := sidecarIdentitySignedPurpose(c.signedType); !ok || purpose != c.purpose {
			t.Errorf("%s signs under %q, %v", c.signedType, purpose, ok)
		}
		signed, err := sidecar.Sign(c.purpose, c.signedType, c.body, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.signedType, err)
		}
		if err := bridge.VerifySigned(signed, c.purpose, c.signedType, bridge.SignedKeyAlgSigning, keys.identityPublicKey()); err != nil {
			t.Errorf("%s: %v", c.signedType, err)
		}
		for _, purpose := range []string{"evs-moved", "store-export", "evs-reseed", "evs-push", bridge.SignedPurposeAuthority} {
			if purpose == c.purpose {
				continue
			}
			if refused, err := sidecar.Sign(purpose, c.signedType, c.body, nil); !errors.Is(err, ErrSidecarSignRefused) || refused != nil {
				t.Errorf("%s signed under %s: %v", c.signedType, purpose, err)
			}
		}
	}
	// and an EvsReseed's purpose keeps its own type: an EvsMoved body never goes out as a re-seed
	if _, err := sidecar.Sign("evs-moved", bridge.SignedType_SIGNED_EVS_RESEED, moved, nil); !errors.Is(err, ErrSidecarSignRefused) {
		t.Errorf("an EvsReseed signed under evs-moved: %v", err)
	}
}

// count bytes of one value.
func testStorageSignBytes(value byte, count int) []byte {
	body := make([]byte, count)
	for i := range body {
		body[i] = value
	}
	return body
}
