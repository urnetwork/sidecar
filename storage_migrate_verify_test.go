//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrateSourceHeadsMustMatchItsVerifiedMirror(t *testing.T) {
	ref := &EvsMirrorRef{RefId: NewId(), Version: 3, Chain: [32]byte{1}}
	otherRef := &EvsMirrorRef{RefId: NewId(), Version: 1, Chain: [32]byte{2}}
	heads := []*protocol.EvsHeadSummary{{RefId: ref.RefId.Bytes(), Version: ref.Version, Chain: ref.Chain[:]}}
	if err := storageMigrateCheckSourceRefs(heads, []*EvsMirrorRef{ref}); err != nil {
		t.Fatal(err)
	}
	if err := storageMigrateCheckSourceRefs(heads, []*EvsMirrorRef{ref, otherRef}); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("an extra mirrored ref: %v", err)
	}
	if err := storageMigrateCheckSourceRefs(heads, nil); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a missing mirrored ref: %v", err)
	}
	heads[0].Version--
	if err := storageMigrateCheckSourceRefs(heads, []*EvsMirrorRef{ref}); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a source behind the verified mirror: %v", err)
	}
	heads[0].Version = ref.Version
	heads[0].Chain = otherRef.Chain[:]
	if err := storageMigrateCheckSourceRefs(heads, []*EvsMirrorRef{ref}); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a source on a different chain: %v", err)
	}
}
