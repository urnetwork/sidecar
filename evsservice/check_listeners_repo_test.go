// The wire-side listeners shape is constrained without unsealing path names.

package evsservice

import (
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Accepts the encrypted shape of an ordinary slot write. The writer and reader tests check its name and signer.
func TestListenersRepoPushFileShape(t *testing.T) {
	directory := sidecar.EvsToken{1}
	slot := sidecar.EvsToken{2}
	appended := func(tokens sidecar.EvsTokenPath, kind protocol.EvsEntryKind, versioning protocol.EvsVersioning) *sidecar.EvsCheckedChange {
		t.Helper()
		entry, err := proto.Marshal(&protocol.EvsEntryVersion{
			Version: 1, PushId: testId("listeners synthetic push").Bytes(),
			Kind: uint32(kind), Versioning: uint32(versioning),
		})
		if err != nil {
			t.Fatal(err)
		}
		sha := sha256.Sum256(entry)
		return &sidecar.EvsCheckedChange{
			Change: &protocol.EvsChange{EntrySha256: sha[:]}, EntryVersion: entry, TokenPath: tokens,
		}
	}
	parent := appended(sidecar.EvsTokenPath{directory}, protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY, protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	path := sidecar.EvsTokenPath{directory, slot}
	file := appended(path, protocol.EvsEntryKind_EVS_ENTRY_FILE, protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
	kept := appended(path, protocol.EvsEntryKind_EVS_ENTRY_FILE, protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	index := appended(path, protocol.EvsEntryKind_EVS_ENTRY_FILE, protocol.EvsVersioning_EVS_VERSIONING_INDEX)
	remove := &sidecar.EvsCheckedChange{Change: &protocol.EvsChange{}, TokenPath: path}
	view := &PushView{Statement: &sidecar.EvsStatement{Push: &protocol.EvsPush{
		RefKind: uint32(protocol.EvsRefKind_EVS_REF_SHARED), RefMode: uint32(protocol.EvsRefMode_EVS_REF_FILE),
	}}, Rights: sidecar.AclEvsWrite}

	for _, test := range []struct {
		name    string
		changes []*sidecar.EvsCheckedChange
		want    EvsCheckReason
	}{
		{name: "ordinary slot and parent", changes: []*sidecar.EvsCheckedChange{parent, file}},
		{name: "kept slot", changes: []*sidecar.EvsCheckedChange{parent, kept}, want: EvsCheckReasonChangeShape},
		{name: "index slot", changes: []*sidecar.EvsCheckedChange{parent, index}, want: EvsCheckReasonChangeShape},
		{name: "multiple slots", changes: []*sidecar.EvsCheckedChange{file, kept}, want: EvsCheckReasonChangeShape},
		{name: "non-admin remove", changes: []*sidecar.EvsCheckedChange{parent, remove}, want: EvsCheckReasonScope},
	} {
		view.Payload = &sidecar.EvsCheckedPayload{Changes: test.changes}
		refusal := checkListenersRepoChanges(view)
		if test.want == 0 {
			if refusal != nil {
				t.Errorf("%s: %v", test.name, refusal)
			}
		} else if refusal == nil || refusal.Reason != test.want {
			t.Errorf("%s: %v, want reason %v", test.name, refusal, test.want)
		}
	}
}
