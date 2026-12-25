//go:build !js

package storageengines

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A person who started free, their one device holding the network's storage, buys a plan whose storage is hosted
// (DESIGN.md D-EVS-80, §7.9's upgrade row). What they stored is in the device's store until a move took it, so the device
// goes on using that store: it reads what was there, takes a new file and a new repository, and follows the log it holds.
func TestAFreeNetworkThatBuysAPlanGoesOnUsingItsOwnStore(t *testing.T) {
	world := newTestFreeNetwork(t, 5*time.Second)
	world.writeFirstFile("kept before the purchase")

	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	hosted := true
	world.net.Fakes().Quota.SetLimits(connect.Id(world.networkId), &sidecar.QuotaLimits{
		Tier: "pro", Limits: map[string]int64{"storage": -1}, StorageHosted: &hosted,
	})
	asks := api.RouteCount("GET /sidecar/limits")
	// the first ask from here is answered with the plan, and the second begins once the device took that answer in
	world.until("the device knows of the purchase", func() bool { return asks+2 <= api.RouteCount("GET /sidecar/limits") })
	current, inUse := world.running.StorageStoreRefs()
	if current.Mode != sidecar.StorageModeHosted || inUse.Mode != sidecar.StorageModeIsland {
		t.Fatalf("after the purchase the storage belongs to %+v, and the device uses %+v", current, inUse)
	}
	if handle := world.running.CurrentStore(); handle.Err() != nil {
		t.Fatalf("the store the device uses: %v", handle.Err())
	}

	world.requireFirstFile("kept before the purchase")
	text := "written after the purchase"
	if _, err := world.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: "later.txt", Content: strings.NewReader(text), Size: int64(len(text))}); err != nil {
		t.Fatalf("a file after the purchase: %v", err)
	}
	read := &bytes.Buffer{}
	if _, err := world.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "later.txt", Fresh: true}, read); err != nil || read.String() != text {
		t.Fatalf("the file after the purchase reads %q, %v", read.String(), err)
	}
	// a new repository is an entry of the log, which only the holder's own store has
	if _, err := world.evs.CreateRepo(world.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL}); err != nil {
		t.Fatalf("a repository after the purchase: %v", err)
	}
}
