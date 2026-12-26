package main

// `ur status`'s index line (D-QUOTA-10; QUOTA-M10-01): under each network, the search index's share of its storage as
// the Sidecar last read it, apart from content, with what the read could not cover; nothing before a read.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestUrStatusShowsTheIndexShareUnderItsNetwork(t *testing.T) {
	readAt := time.Date(2026, time.November, 19, 6, 30, 0, 0, time.UTC)
	shared := sidecar.NewId()
	unread := sidecar.NewId()
	none := sidecar.NewId()
	reply := &urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
		{NetworkId: shared, State: "online", IndexShare: &sidecar.SidecarIndexShare{RepoCount: 3, FileCount: 12, ByteCount: 40960, ReadAt: readAt}},
		{NetworkId: unread, State: "online", IndexShare: &sidecar.SidecarIndexShare{RepoCount: 2, UnreadRepoCount: 1, FileCount: 1, ByteCount: 512, ReadAt: readAt}},
		{NetworkId: none, State: "online"},
	}}
	// the reply crosses the daemon's socket as JSON, the share with it
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &urStatusReply{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	cli, out, _ := newTestUrCli("")
	printUrStatus(cli, decoded)
	shown := out.String()
	for _, want := range []string{
		"  index:    40960 bytes in 12 files across 3 repos, read 2026-11-19T06:30:00Z\n",
		"  index:    512 bytes in 1 files across 2 repos, 1 of them unread, read 2026-11-19T06:30:00Z\n",
	} {
		if !strings.Contains(shown, want) {
			t.Fatalf("ur status printed:\n%s\nwithout %q", shown, want)
		}
	}
	if count := strings.Count(shown, "  index:"); count != 2 {
		t.Fatalf("%d index lines for two networks with a share:\n%s", count, shown)
	}
}

// What keeps a device's record entries back stands under its network, with the log and the reason, and nothing does while
// they go: a request whose card shows on no device has its reason here.
func TestUrStatusShowsWhatHoldsTheRecord(t *testing.T) {
	logId := sidecar.NewId()
	since := time.Date(2026, time.November, 19, 6, 30, 0, 0, time.UTC)
	reply := &urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
		{NetworkId: sidecar.NewId(), State: "online", RecordHolds: []sidecar.RecordHold{
			{Step: sidecar.RecordHoldPush, LogId: &logId, Reason: "evs unreachable", Since: since},
			{Step: sidecar.RecordHoldSeal, Reason: "no key", Since: since},
		}},
		{NetworkId: sidecar.NewId(), State: "online"},
	}}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &urStatusReply{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	cli, out, _ := newTestUrCli("")
	printUrStatus(cli, decoded)
	shown := out.String()
	want := "  record:   entries wait to be sent in log " + logId.String() + " since 2026-11-19T06:30:00Z: evs unreachable\n" +
		"  record:   entries wait to be sealed since 2026-11-19T06:30:00Z: no key\n"
	if !strings.Contains(shown, want) || strings.Count(shown, "  record:") != 2 {
		t.Fatalf("ur status printed:\n%s\nwithout %q alone", shown, want)
	}
}

// The daemon hands on what the Sidecar it hosts says is held, in that network's own row, once it has been for long enough.
// The device's follower refuses the log, so that no push loop of its own binds the record or holds anything beside.
func TestDaemonStatusNamesWhatHoldsANetworksRecord(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	other := sha256.Sum256([]byte("a genesis no network here signed"))
	running := world.host(network, &sidecar.SidecarEnrollAnchor{GenesisSha256: other[:]})
	if _, err := running.ConfigFollower().WaitStanding(world.ctx); !errors.Is(err, sidecar.ErrSidecarConfigRefused) {
		t.Fatalf("a follower shown another genesis: %v", err)
	}
	vaultId := network.Id("the owner's vault")
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.Header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	}))
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(sidecar.RecordStreamsUnavailable{}, func() sidecar.RecordAuthView { return sidecar.NewRecordAuthView(network.State()) })
	if err := record.PrepareDirectWrites(world.ctx); !errors.Is(err, sidecar.ErrRecordStreamsUnavailable) {
		t.Fatalf("a vault whose stream does not read: %v", err)
	}
	target := &urDaemonNetwork{daemon: world.daemon(running).daemon}
	if statuses := target.networkStatuses(); len(statuses) != 1 || len(statuses[0].RecordHolds) != 0 {
		t.Fatalf("a hold that has just begun is shown: %+v", statuses)
	}
	world.net.Clock().Advance(sidecar.DefaultSidecarSettings().Record.HoldNoticeAfter)
	statuses := target.networkStatuses()
	if len(statuses) != 1 || len(statuses[0].RecordHolds) != 1 {
		t.Fatalf("the daemon's status: %+v", statuses)
	}
	if hold := statuses[0].RecordHolds[0]; hold.Step != sidecar.RecordHoldPush || hold.LogId == nil || *hold.LogId != vaultId || hold.Reason == "" {
		t.Fatalf("the daemon's status shows %+v as held", hold)
	}
}
