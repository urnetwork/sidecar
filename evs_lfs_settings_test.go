//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The git-lfs settings file's read (owner decision 815; R-EVS-14): nothing bounds the file, so a prune reads it into a
// blob and decodes it field by field, an unknown field's bytes skipped as they are read; a settings file of a window
// beside 16 MiB of an unknown field reads its window with the heap within the working set, measured in the probe's
// stopped-world child on the stand-in, its answers streamed and the client's sealed store on disk
// (evs_small_reads_test.go). The decoder reads what DecodeEvsLfsSettings always read.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The settings file, a window of 10 days beside an unknown field of 16 MiB: a prune's read takes the window through a
// blob, the unknown field skipped as it is read, the heap growing within the working set.
func TestEvsLfsWindowReadsItsSettingsFromDisk(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const unknownByteCount = 16 * 1024 * 1024
	ctx := context.Background()
	writer := newEvsSmallReadsWriter(t)
	writer.server.format2 = true
	writer.test.client.SetFormat2Source(func() bool { return true })
	writer.test.client.EnableFormat2Reader()
	writer.world.otherRef(EvsLfsRefName)
	store := NewEvsLfsStore(writer.repo)
	writer.server.know(EvsLfsSettingsPath)
	func() {
		content := protowire.AppendTag(EncodeEvsLfsSettings(10), 2, protowire.BytesType)
		content = protowire.AppendBytes(content, evsTestContent("an unknown field", unknownByteCount))
		write := &EvsPathWrite{
			Path: EvsLfsSettingsPath, Content: bytes.NewReader(content),
			Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn},
		}
		if _, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}}); err != nil {
			t.Fatal(err)
		}
	}()
	alarms := 0
	var window time.Duration
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		window, err = store.Window(ctx, evsTestLfsAdmin(true), func(error) { alarms += 1 })
	})
	t.Logf("a settings file past %d bytes read for its window, the heap growing %d bytes", unknownByteCount, growth)
	if err != nil || window != 10*24*time.Hour || alarms != 0 {
		t.Fatalf("the window read %s, alarming %d times: %v", window, alarms, err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the window's read grew the heap %d bytes", growth)
	}
}

// The decoder reads a body field by field as DecodeEvsLfsSettings always read its bytes: unknown fields of every wire
// type skipped, a group to its end, and a cut field, a bad tag, a stray end group or a window past 32 bits refused.
func TestEvsLfsSettingsDecodeSkipsUnknownFields(t *testing.T) {
	window := EncodeEvsLfsSettings(9)
	unknown := protowire.AppendTag(nil, 3, protowire.VarintType)
	unknown = protowire.AppendVarint(unknown, 1<<40)
	unknown = protowire.AppendTag(unknown, 4, protowire.Fixed32Type)
	unknown = protowire.AppendFixed32(unknown, 7)
	unknown = protowire.AppendTag(unknown, 5, protowire.Fixed64Type)
	unknown = protowire.AppendFixed64(unknown, 7)
	unknown = protowire.AppendTag(unknown, 6, protowire.BytesType)
	unknown = protowire.AppendBytes(unknown, []byte("skipped"))
	unknown = protowire.AppendTag(unknown, 7, protowire.StartGroupType)
	// a field 1 inside a group is the group's, not the window
	unknown = append(unknown, EncodeEvsLfsSettings(400)...)
	unknown = protowire.AppendTag(unknown, 7, protowire.EndGroupType)
	for label, body := range map[string][]byte{
		"before": append(bytes.Clone(unknown), window...),
		"after":  append(bytes.Clone(window), unknown...),
	} {
		if days, err := DecodeEvsLfsSettings(body); err != nil || days != 9 {
			t.Errorf("unknown fields %s the window: %d days, %v", label, days, err)
		}
	}
	tooLarge := protowire.AppendTag(nil, 1, protowire.VarintType)
	tooLarge = protowire.AppendVarint(tooLarge, 1<<32)
	for label, body := range map[string][]byte{
		"a cut bytes field":  append(protowire.AppendTag(nil, 6, protowire.BytesType), 5, 'a'),
		"a cut varint":       {0x08, 0x80},
		"field 0":            {0x00},
		"a stray end group":  protowire.AppendTag(nil, 7, protowire.EndGroupType),
		"an unended group":   protowire.AppendTag(nil, 7, protowire.StartGroupType),
		"another end group":  protowire.AppendTag(protowire.AppendTag(nil, 7, protowire.StartGroupType), 8, protowire.EndGroupType),
		"a window past 2^32": tooLarge,
		"wire type 6":        {0x0e},
	} {
		if _, err := DecodeEvsLfsSettings(body); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// Whether a settings version's signer was a repo admin at its push's auth position, by a verified state: an admin's is
// yes, any other's no where the state's rows still tell it, and before them no answer rather than a no.
func TestEvsLfsAdminAtTheAuthPosition(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := testConfigId("a repo with large files")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	state := net.log.State()
	at := state.Pin().GetVersion()
	if admin, err := evsLfsAdminAt(state, repoId, net.owner.sidecarId, at); err != nil || !admin {
		t.Fatalf("the repo's creator: %t, %v", admin, err)
	}
	stranger := testConfigId("a stranger")
	if admin, err := evsLfsAdminAt(state, repoId, stranger, at); err != nil || admin {
		t.Fatalf("a sidecar with no rights: %t, %v", admin, err)
	}
	folded := &evsTestLfsFoldedState{ConfigState: state, retentionPoint: at + 1}
	if admin, err := evsLfsAdminAt(folded, repoId, stranger, at); !errors.Is(err, ErrGkmAuthNotRetained) || admin {
		t.Fatalf("a signer before the rows the state retains: %t, %v", admin, err)
	}
	if admin, err := evsLfsAdminAt(folded, repoId, net.owner.sidecarId, at); err != nil || !admin {
		t.Fatalf("an admin who still stands, before the rows the state retains: %t, %v", admin, err)
	}
}

// A state whose rows were folded up to retentionPoint.
type evsTestLfsFoldedState struct {
	*ConfigState
	retentionPoint uint64
}

// Where the folded rows end.
func (self *evsTestLfsFoldedState) RetentionPoint() uint64 {
	return self.retentionPoint
}

// An admin answer that is the same for every signer.
func evsTestLfsAdmin(admin bool) EvsLfsAdminFunction {
	return func(Id, uint64) (bool, error) { return admin, nil }
}
