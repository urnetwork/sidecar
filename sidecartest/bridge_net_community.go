//go:build !sidecar_http && !ios_extension

// An app host's VPN component following its Community store on BridgeNet (STORAGE-814 T62; D-SDK-35; FS-146; owner
// decision 816's answer 15): an app host started with BridgeNetAppHostSettings.Community reads through a Community feed
// (sidecar.ForwarderCommunity) over its Forwarder's store, as an app's component does:
//
//	marker    SetLocalStore stands for api marking the network's log local_store: T2's fake api takes the mark, and
//	          every Community app host's projection read is answered its 409 local_store from then on, while the
//	          network's writer goes on sequencing at api, which stands for the store here
//	role      RunCommunityRole stands for the app's sidecar role at its run (sdk's sendForwardingWitness): what the
//	          store holds of the log past the component's tip, a page at a time with each base's rows and, to a
//	          component that holds no entry, the Signed Genesis, through the device RPC's own call (TakeFor), then the
//	          role's witness of the store's tip, which returns once the Forwarder's loop has followed it
//	between   between runs the component keeps its last verified state, so a narrowing in the store waits for the
//	          next run; nothing here hands a page on its own
//
// What is not the system here: T2's heads are FakeConfigHeads, which no evs serves, while a Community component reads a
// base's head only from the role's recording of its evs read (bridge_forward_community.go's heads row); so a schedule
// starts the app host while api serves the log, which compiles its base and keeps the head in the Forwarder's store,
// marks the log local_store after, and folds no base after the mark. The role hands no gkm statement, since BridgeNet
// seals under its one generation, which the component holds from its start, nor any paired answer. The 90 s within
// which connect closes a client api removed is server's exchange's (T3); T2's api removes it, and the exchange here
// closes nothing.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar"
)

// The network's api where it is T2's fake, nil where it is another tier's.
func (self *BridgeNet) FakeApi() *FakeApi {
	if api, ok := self.admission.api.(fakeApiAdmission); ok {
		return api.api
	}
	return nil
}

// api marks the network's log local_store, or with local false serves it again (the file's marker row). Fails the test
// on a tier whose api is not T2's fake.
func (self *BridgeNet) SetLocalStore(local bool) {
	self.t.Helper()
	api := self.FakeApi()
	if api == nil {
		self.t.Fatal("api's local_store marker is T2's fake api's")
	}
	api.SetLocalStore(self.NetworkId(), local)
}

// api's projection as a Community app host's Forwarder reads it: its 409 local_store while api marks the log.
type bridgeNetLocalStoreProjection struct {
	bridgeNet *BridgeNet
	api       sidecar.ConfigProjectionReader
}

func (self *bridgeNetLocalStoreProjection) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	if api := self.bridgeNet.FakeApi(); api != nil && api.LocalStore(self.bridgeNet.NetworkId()) {
		return nil, &sidecar.SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusConflict, Code: "local_store"}
	}
	return self.api.ReadConfigProjection(ctx, after)
}

// The feed over the host's Forwarder store and the readers its Forwarder reads through: api's projection behind the
// marker, the network's heads and gkm (the file's comment).
func (self *BridgeNetHost) communityReaders(projection sidecar.ConfigProjectionReader, heads sidecar.ConfigHeadReader, gkm sidecar.ForwarderGkm) (
	*sidecar.ForwarderCommunity, sidecar.ConfigProjectionReader, sidecar.ConfigHeadReader, sidecar.ForwarderGkm, error,
) {
	community, err := sidecar.NewForwarderCommunity(&sidecar.ForwarderCommunityArgs{
		NetworkId:    self.bridgeNet.NetworkId(),
		Pending:      self.app.pending,
		ConfigRepoId: self.bridgeNet.admission.ConfigRepoId(),
		Store:        self.app.forwarderStore,
		Log:          sidecar.NewNoopLogger(),
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	marked := &bridgeNetLocalStoreProjection{bridgeNet: self.bridgeNet, api: projection}
	return community, community.Projection(marked), community.Heads(heads, nil), community.Gkm(gkm), nil
}

// The feed the host's Forwarder reads through and the Forwarder, nil for a host started without Community.
func (self *BridgeNetHost) currentCommunity() (*sidecar.Forwarder, *sidecar.ForwarderCommunity) {
	if self.app == nil {
		return nil, nil
	}
	self.app.stateLock.Lock()
	defer self.app.stateLock.Unlock()
	return self.app.forwarder, self.app.community
}

// The host's feed, nil for a host started without Community.
func (self *BridgeNetHost) Community() *sidecar.ForwarderCommunity {
	_, community := self.currentCommunity()
	return community
}

// One page through the device RPC's call, as a sidecar role hands it: taken by the feed, which hints the Forwarder, or
// refused whole; and where the component stands then.
func (self *BridgeNetHost) HandCommunity(page *sidecar.ForwarderCommunityPage) (*sidecar.ForwarderCommunityStanding, error) {
	forwarder, community := self.currentCommunity()
	if forwarder == nil || community == nil {
		return nil, errors.New("the app host's Forwarder reads through no Community feed")
	}
	return community.TakeFor(forwarder, page)
}

// The names of the feed's records in the Forwarder's store, none on a network api serves.
func (self *BridgeNetHost) CommunityRecordNames() ([]string, error) {
	if self.app == nil {
		return nil, errors.New("not an app host")
	}
	entries, err := self.app.forwarderStore.List("community-")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names, nil
}

// The app's sidecar role at one run (the file's role row): asks where the component stands with an empty page, and
// where it stands on Community hands what the store holds past its tip, a page at a time; then witnesses the store's
// tip, whatever the hand-off met, as sdk's sendForwardingWitness does, which returns once the Forwarder's loop has
// followed it. A component api has not marked takes nothing: the run hands no page and witnesses. Answers the entries
// handed and the hand-off's error, a refusal included.
func (self *BridgeNetHost) RunCommunityRole() (int, error) {
	forwarder, community := self.currentCommunity()
	if forwarder == nil || community == nil {
		return 0, errors.New("the app host's Forwarder reads through no Community feed")
	}
	handed, handErr := self.handCommunityLog(forwarder, community)
	if err := forwarder.Witness(self.bridgeNet.admission.Tip(), false); err != nil {
		return handed, errors.Join(handErr, fmt.Errorf("the role's witness: %w", err))
	}
	return handed, handErr
}

// The log part of RunCommunityRole.
func (self *BridgeNetHost) handCommunityLog(forwarder *sidecar.Forwarder, community *sidecar.ForwarderCommunity) (int, error) {
	standing, err := community.TakeFor(forwarder, &sidecar.ForwarderCommunityPage{})
	if err != nil {
		return 0, err
	}
	if !standing.Community {
		return 0, nil
	}
	reader := self.bridgeNet.admission.projection()
	after := standing.Tip.GetVersion()
	handed := 0
	for {
		projection, err := reader.ReadConfigProjection(self.ctx, after)
		if err != nil {
			return handed, fmt.Errorf("the store's log after %d: %w", after, err)
		}
		if len(projection.Entries) == 0 {
			return handed, nil
		}
		page := &sidecar.ForwarderCommunityPage{Entries: projection.Entries, Rows: projection.Rows}
		if after == 0 {
			page.SignedGenesis = projection.SignedGenesis
		}
		if standing.PageByteCount < page.ByteCount() {
			return handed, fmt.Errorf("a page of %d bytes, past the component's %d", page.ByteCount(), standing.PageByteCount)
		}
		if standing, err = community.TakeFor(forwarder, page); err != nil {
			return handed, err
		}
		handed += len(page.Entries)
		after += uint64(len(page.Entries))
		if !projection.More {
			return handed, nil
		}
	}
}
