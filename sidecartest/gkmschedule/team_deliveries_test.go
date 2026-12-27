package gkmschedule

// A Team of 1,000 on key deliveries alone (owner decisions 610 and 1598), as every network runs: one rotation reaches
// each of the 1,000, and one after a person was removed reaches everyone else and nothing of it that person's device.
// What a rotation costs its device and each reader is logged and held to a bound that a phone and gkm's limits take.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	fsKeysTeamDeliveryCount = 1000
	// What one rotation may send: 1,000 deliveries of under 6 KB each, and few enough requests for a phone.
	fsKeysTeamRotationMaxByteCount    = 6 * 1000 * 1000
	fsKeysTeamRotationMaxRequestCount = 40
	// What a reader may take up to open a new key: it asks for its own delivery, never for the others'.
	fsKeysTeamReadMaxByteCount    = 64 * 1000
	fsKeysTeamReadMaxRequestCount = 10
)

// What a device sent and got through its transport.
type fsKeysTraffic struct {
	requestCount  int
	sentByteCount int64
}

// Counts what device sends from here on.
func fsKeysCountTraffic(t *testing.T, device *FsKeysDevice) *fsKeysTraffic {
	traffic := &fsKeysTraffic{}
	device.Transport.Before = func(request *http.Request) FsKeysFault {
		traffic.requestCount += 1
		if request.Body != nil {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatal(err)
			}
			traffic.sentByteCount += int64(len(body))
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		return FsKeysFaultNone
	}
	return traffic
}

func TestARotationReachesATeamOfAThousand(t *testing.T) {
	world := FsKeysV0(FsKeysT2(t))(protocol.RepoKind_REPO_KIND_GENERAL)
	owner := world.AddMember("owner", false)
	bulk := []*FsKeysDevice{}
	for index := range fsKeysTeamDeliveryCount {
		// a person each, with one device
		device := world.addWrappedMember(world.NewMember(), fmt.Sprintf("m%d", index))
		device.Offline = true
		bulk = append(bulk, device)
	}
	first, last, removed := bulk[0], bulk[len(bulk)-1], bulk[len(bulk)/2]
	world.Grant(true, append([]*FsKeysDevice{owner}, bulk...)...)
	world.Creator(owner)
	world.Advance()
	for _, device := range bulk {
		device.PublishReaderKey()
	}
	world.Publish()
	world.Create(owner)
	if count := len(world.WrapRecipients(1)); count != fsKeysTeamDeliveryCount {
		t.Fatalf("generation 1 reached %d of %d devices", count, fsKeysTeamDeliveryCount)
	}

	rotate := func(what string, flow func() (*sidecar.EvsRepoKey, error)) *sidecar.EvsRepoKey {
		traffic := fsKeysCountTraffic(t, owner)
		began := time.Now()
		key, err := flow()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		t.Logf("%s: %d deliveries, %d requests, %d KB sent, %s", what, len(world.WrapRecipients(key.Generation())), traffic.requestCount, traffic.sentByteCount/1000, time.Since(began).Round(time.Millisecond))
		if fsKeysTeamRotationMaxRequestCount < traffic.requestCount || fsKeysTeamRotationMaxByteCount < traffic.sentByteCount {
			t.Errorf("%s took %d requests and %d bytes", what, traffic.requestCount, traffic.sentByteCount)
		}
		return key
	}
	read := func(device *FsKeysDevice, generation uint64) {
		device.Take(world.Log.Tip())
		traffic := fsKeysCountTraffic(t, device)
		began := time.Now()
		if err := world.holdsGeneration(device, generation); err != nil {
			t.Fatalf("%s opens nothing of generation %d: %v", device.Label, generation, err)
		}
		t.Logf("%s opened generation %d: %d requests, %d bytes sent, %s", device.Label, generation, traffic.requestCount, traffic.sentByteCount, time.Since(began).Round(time.Millisecond))
		if fsKeysTeamReadMaxRequestCount < traffic.requestCount || fsKeysTeamReadMaxByteCount < traffic.sentByteCount {
			t.Errorf("%s took %d requests and %d bytes", device.Label, traffic.requestCount, traffic.sentByteCount)
		}
	}

	second := rotate("a rotation", func() (*sidecar.EvsRepoKey, error) { return owner.Client.RotateRepo(world.Ctx, world.RepoId) })
	if second.Generation() != 2 || len(world.WrapRecipients(2)) != fsKeysTeamDeliveryCount {
		t.Fatalf("generation %d reached %d of %d devices", second.Generation(), len(world.WrapRecipients(2)), fsKeysTeamDeliveryCount)
	}
	read(first, 2)
	read(last, 2)
	read(removed, 2)

	// a person leaves: the owner's next write waits for the new key, which the person's device gets nothing of
	world.RevokeMember(sidecar.Id(removed.row.GetMemberId()))
	world.Advance()
	third := rotate("the rotation after a removal", func() (*sidecar.EvsRepoKey, error) {
		return owner.Client.EnsureWritable(world.Ctx, world.RepoId)
	})
	recipients := world.WrapRecipients(3)
	if third.Generation() != 3 || third.Cause() != sidecar.GkmCauseRemove || len(recipients) != fsKeysTeamDeliveryCount-1 || recipients[removed.SidecarId()] {
		t.Fatalf("generation %d for cause %d reached %d devices, the removed one %t", third.Generation(), third.Cause(), len(recipients), recipients[removed.SidecarId()])
	}
	read(first, 3)
	read(last, 3)
	if err := world.holdsGeneration(removed, 3); err == nil {
		t.Fatal("the removed device opened what was written after its removal")
	}
}
