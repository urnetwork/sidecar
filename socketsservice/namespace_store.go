// evs/store on the engine (§9.4, §9.5, §9.6, §9.9, D-SOCK-17; owner decision 816): each Community store's holder
// serves its storage service on the reserved plaintext name evs/store, and a dial names its holder.
//
// Registration. The engine registers these hooks itself (NewSocketsService), so the namespace is open on every
// engine. A sidecar of the name's network registers evs/store with app_mode network or island, a store_genesis of
// SocketFormatSettings.StoreGenesisByteCount bytes and the protocol evs-store. The registration path runs a branch
// like ur/'s: no MayListen and no §8 grant on any tier, since holding the store is the listen's authority, so an
// upgraded network's leftover local store still serves; but unlike ur/ the claim is checked, on a Community
// projection view its body alone (gate_community.go), and ValidateListen holds the claim's store_genesis to the
// entry's, which the claim covers beside its mark (owner decision 816's answer 23). An edge's entry is refused.
//
// Find. holder is required exactly on evs/store, and only a sidecar of the name's own network, never an edge, may
// Find it. No dial check and no listener check run: the store's admission is the dial's authority, and the holder
// admits by its own reading of its log. The kill set, the removed clients and the spent check stay, the spent check
// marking a spent network's tickets direct-only rather than refusing them: its device still reaches its store's
// holder on a direct path alone, its dialer refusing a relayed one (§20.6; storage-plan-spent-direct-path, QD-1573).
// The pick names the holder (SocketStorePickRequest.HolderSidecarId), so of several holders only the named one is
// picked, with no backup, and the engine checks the picked lease's sidecar again, so a store that ignores the field
// fails closed with no_listener. The ticket names evs/store with policy_version 0, no grant id and no grant expiry,
// and no {svc_} pair is written, since neither end is an edge.
//
// Safe for concurrent use.

package socketsservice

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// evs/store's hooks, built in.
type socketStoreNamespace struct {
	format *sidecar.SocketFormatSettings
}

var _ SocketNamespaceHooks = (*socketStoreNamespace)(nil)

// See SocketNamespaceHooks: a sidecar's evs/store entry, marked network or island, with its store Genesis's hash, the
// evs-store protocol, and a claim whose store_genesis is the entry's. The registration path has checked the claim's
// other fields and, where the view holds the key, its signature; no listen verdict is passed.
func (self *socketStoreNamespace) ValidateListen(ctx context.Context, check *SocketListenCheck) error {
	if check.Namespace != sidecar.SocketNamespaceStore || check.Name != sidecar.SocketStoreName || check.Registration == nil {
		return fmt.Errorf("%w: not an evs/store entry", ErrSocketListenRefused)
	}
	if check.SidecarId == nil || *check.SidecarId == (connect.Id{}) {
		return fmt.Errorf("%w: only a sidecar holds a store", ErrSocketListenRefused)
	}
	registration := check.Registration
	switch registration.AppMode {
	case sidecar.SocketStoreAppModeNetwork, sidecar.SocketStoreAppModeIsland:
	default:
		return fmt.Errorf("%w: app_mode is neither network nor island", ErrSocketListenRefused)
	}
	if len(registration.StoreGenesis) != self.format.StoreGenesisByteCount {
		return fmt.Errorf("%w: store_genesis is not a Genesis hash", ErrSocketListenRefused)
	}
	if registration.Protocol != sidecar.SocketStoreProtocol {
		return fmt.Errorf("%w: protocol is not evs-store", ErrSocketListenRefused)
	}
	if !socketStoreClaimGenesisHolds(registration) {
		return fmt.Errorf("%w: the claim does not cover store_genesis", ErrSocketListenRefused)
	}
	return nil
}

// Whether registration's claim body carries its store_genesis. The signature, where checked, was checked before.
func socketStoreClaimGenesisHolds(registration *sidecar.SocketRegistration) bool {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(registration.Claim, signed); err != nil {
		return false
	}
	claim := &protocol.SocketRegistrationClaim{}
	if err := proto.Unmarshal(signed.GetBody(), claim); err != nil {
		return false
	}
	return 0 < len(registration.StoreGenesis) && string(claim.GetStoreGenesis()) == string(registration.StoreGenesis)
}

// See SocketNamespaceHooks: nothing follows a store's first holder.
func (self *socketStoreNamespace) FirstListen(networkId connect.Id, name string) {}

// See SocketNamespaceHooks: nothing follows a store's last holder.
func (self *socketStoreNamespace) LastUnlisten(networkId connect.Id, name string) {}

// Step 7's check that the pick named the holder (D-SOCK-17): the picked listeners whose lease's sidecar is holder,
// primary first, with no backup. A store that ignored HolderSidecarId leaves none, and the Find answers no_listener.
func socketStoreHolderPick(pick *SocketStorePickResult, holder connect.Id) *SocketStorePickResult {
	for _, listener := range []*SocketStoreListener{pick.Primary, pick.Backup} {
		if listener != nil && listener.SidecarId != nil && *listener.SidecarId == holder {
			kept := *pick
			kept.Primary, kept.Backup = listener, nil
			return &kept
		}
	}
	return nil
}
