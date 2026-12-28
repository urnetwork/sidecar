//go:build !sidecar_http

// FS-101's r/ file cases across the retention horizon (RECORD-M10-02): admin E's repo file at n0 is taken by a fresh
// member device once api has dropped n0's entry and chain value, judging E's right by the access log's positions; a
// compromise revocation of E from a since_n at or before n0 voids it with an alarm, and the device that holds P's other
// admin row puts the item again, which readers take. And no put goes over a version of the file that its device holds
// and cannot judge yet.

package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestDirectoryRepoFileAcrossTheRetentionHorizon(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	eMember, fMember := sidecar.NewId(), sidecar.NewId()
	e := world.memberWriter(eMember)
	f := world.memberWriter(fMember)
	world.publish()
	repoId := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, e, f)
	eDevice := world.device(e)
	eDevice.mustSync(t)
	n0 := world.directoryAuth.Tip().Pin().GetVersion()
	item := testRepoItem(t, e.sidecarId, &eMember, repoId, protocol.RepoKind_REPO_KIND_GENERAL, 1, world.clock.Now().UnixMilli(), "payroll exports", false)
	if _, err := eDevice.client.WriteRepoFile(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	fDevice := world.device(f)
	fDevice.mustSync(t)

	// 30 days and 10 folds past n0, with 4,096 positions of growth: n0 and its chain value are no longer held
	world.advance(sidecar.DirectoryPinPositionCount+1, time.Millisecond)
	for fold := 0; fold < 10; fold += 1 {
		world.advance(1, 3*24*time.Hour)
	}
	world.directoryAuth.RetainFrom(n0 + 1)
	world.recordAuth.RetainFrom(n0 + 1)
	fresh := world.reader(nil)
	fresh.mustSync(t)
	shown := testRepoItemShown(t, fresh, repoId)
	if shown == nil || shown.SignerSidecarId != e.sidecarId || shown.Announcement.GetWhat().GetTitle() != "payroll exports" {
		t.Fatalf("a fresh device past n0's retention: %v, alarms %v", shown, fresh.alarmReasons())
	}
	if alarms := fresh.alarmReasons(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}

	// a compromise revocation of E from a since_n at n0: E's file is void, alarming, and F's device puts it again
	admission := world.directoryFixture.Sidecars[e.sidecarId]
	admission.RevokedAt = world.directoryAuth.Tip().Pin().GetVersion() + 1
	admission.CompromisedSince = n0
	world.recordFixture.CompromisedSince = map[sidecar.Id]uint64{e.sidecarId: n0}
	world.publish()
	fresh.mustSync(t)
	if testRepoItemShown(t, fresh, repoId) != nil || fresh.alarmsNaming(sidecar.SidecarRecordAlarmBadEntry, e.sidecarId) != 1 {
		t.Errorf("a compromised signer's file: alarms %v", fresh.alarmReasons())
	}
	fDevice.mustSync(t)
	writes, err := fDevice.client.MaintainRepos(t.Context())
	if err != nil || len(writes) != 1 {
		t.Fatalf("the re-sign: %d writes, %v", len(writes), err)
	}
	// RECORD-M10-03 routes the re-sign to an r/ file; here F's device writes the same item there as its own
	if _, err := fDevice.client.WriteRepoFile(t.Context(), writes[0].Item); err != nil {
		t.Fatal(err)
	}
	fDevice.flush(t)
	fresh.mustSync(t)
	shown = testRepoItemShown(t, fresh, repoId)
	if shown == nil || shown.SignerSidecarId != f.sidecarId || shown.Announcement.GetVersion() != 2 {
		t.Errorf("the re-signed item: %v", shown)
	}
}

// P's other admin marks it private at a pin ahead of this admin's state, whose device cannot judge the marker yet. An
// announcement its person asks for is refused as a path conflict and the marker stands, whether the device held the
// marker before the ask, or the marker came between the item's checks and its put, unread or read by another sync of
// the device's. Once the state has reached the marker's pin, the person sees the marker and may announce P above it.
func TestDirectoryRepoFileGoesOverNoVersionItCannotJudge(t *testing.T) {
	for _, test := range []struct {
		name string
		// the marker comes while the device signs the item it is about to put
		signing bool
		// the device reads the marker as it comes
		read bool
	}{
		{name: "held before the ask", read: true},
		{name: "unread at the put", signing: true},
		{name: "read by another sync before the put", signing: true, read: true},
	} {
		world := newTestDirectoryWorld(t, nil)
		owner := world.memberWriter(sidecar.NewId())
		admin := world.memberWriter(sidecar.NewId())
		world.publish()
		repoId := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, owner, admin)
		ownerDevice := world.device(owner)
		if _, err := ownerDevice.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Confirmed: true}); err != nil {
			t.Fatal(test.name+":", err)
		}
		ownerDevice.mustSync(t)

		stale := world.directoryAuth.Tip()
		behind := true
		var adminDevice *testDirectoryDevice
		mark := func() {
			t.Helper()
			if _, err := ownerDevice.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, Private: true, Confirmed: true}); err != nil {
				t.Fatal(test.name+":", err)
			}
			if test.read {
				adminDevice.mustSync(t)
			}
		}
		signing := false
		adminDevice = world.deviceWith(admin, &testDirectoryClientOptions{
			auth: func() sidecar.DirectoryAuthView {
				if behind {
					return stale
				}
				return world.directoryAuth.Tip()
			},
			sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
				if signing && signedType == bridge.SignedType_SIGNED_DIRECTORY_REPO {
					signing = false
					mark()
				}
				return admin.sign(purpose, signedType, body, agentId)
			},
		})
		adminDevice.mustSync(t)
		world.publish()
		if test.signing {
			signing = true
		} else {
			mark()
		}

		_, err := adminDevice.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Description: "the redesign", Confirmed: true})
		if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
			t.Fatalf("%s: an item over a marker its device cannot judge yet: %v", test.name, err)
		}
		if signing {
			t.Fatal(test.name + ": the marker never came")
		}
		reader := world.reader(nil)
		reader.mustSync(t)
		if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.SignerSidecarId != owner.sidecarId || marker.Announcement.GetVersion() != 2 {
			t.Fatalf("%s: the owner's marker: %v", test.name, marker)
		}

		behind = false
		adminDevice.mustSync(t)
		if marker := testRepoItemShown(t, adminDevice.testDirectoryReader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate {
			t.Fatalf("%s: the marker at its pin: %v", test.name, marker)
		}
		if _, err := adminDevice.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Confirmed: true}); err != nil {
			t.Fatal(test.name+":", err)
		}
		reader.mustSync(t)
		if shown := testRepoItemShown(t, reader, repoId); shown == nil || shown.Announcement.GetVersion() != 3 || shown.Announcement.GetWhat().GetTitle() != "design notes" {
			t.Errorf("%s: announced above the marker: %v", test.name, shown)
		}
		if alarms := reader.alarmReasons(); len(alarms) != 0 {
			t.Errorf("%s: alarms %v", test.name, alarms)
		}
	}
}
