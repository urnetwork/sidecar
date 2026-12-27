//go:build !ios_extension && !sidecar_http

// A person's own acts on this Sidecar's shares with other networks, for a host that runs the core itself: an app, and
// ur.io's page Worker (§17.9; decisions 1434 and 1438; I-2). Each is the BridgeFiler's of NetworkShares, as a confirmed
// act of a person: an agent, MCP and a hook have none of them.
//
// Where a browser runs this, whoever runs its page could press the buttons of the screen. So each act takes the person's
// presence key first (harness_save.go), over exactly what the screen showed. One that waits for an approval and goes on
// after it isn't asked again. The network's log asks the key once more for a grant that End takes back. An app has asked
// the person before the act reaches the core.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long a confirmed act may wait for its approval without the key being asked again.
const networkShareConfirmedFor = 30 * time.Minute

// The acts of one screen. Safe for concurrent use.
type NetworkShareActs struct {
	owner *Sidecar

	stateLock sync.Mutex
	// what the presence key confirmed and is not done yet, by its content's hash, until when
	confirmed map[[sha256.Size]byte]time.Time
}

// The acts for a screen that opens now.
func (self *Sidecar) NetworkShareActs() *NetworkShareActs {
	return &NetworkShareActs{owner: self, confirmed: map[[sha256.Size]byte]time.Time{}}
}

// A share as its approving admin is shown it before turning it on.
type NetworkSharePreview struct {
	ShareId Id
	// The network that accepted, the zero id while none did.
	NetworkId Id
	// The other network accepted, and it can be turned on.
	Ready          bool
	Targets        []*BridgeShareListTarget
	KeyFingerprint string

	preview *BridgeSharePreview
}

// How an act's files are signed: the person confirmed it, and check proves so where their key is asked for.
func (self *NetworkShareActs) origin(check SidecarPresenceCheck) *BridgeFileOrigin {
	return &BridgeFileOrigin{Act: SidecarActConfirmed, Check: check}
}

// Has the presence key confirm an act where a browser runs this, once for the act: until done says that it is over.
// facts makes the lines of what it does, only where somebody is asked.
func (self *NetworkShareActs) confirm(ctx context.Context, act string, content any, facts func() ([]*ApprovalLine, error)) (done func(err error), err error) {
	encoded, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	encoded = append([]byte(act+"\x00"), encoded...)
	saving := &harnessSaving{save: HarnessSaveNetworkShare, content: encoded}
	gate, err := self.owner.openHarnessSave(saving)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(encoded)
	done = func(err error) {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			return
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.confirmed, key)
	}
	now := self.owner.clock.Now()
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return now.Before(self.confirmed[key])
	}()
	if held || !gate.waits(nil) {
		return done, nil
	}
	if saving.facts, err = facts(); err != nil {
		return nil, err
	}
	// a share is the network's, which every question names, and in no vault
	if err := gate.confirm(ctx, Id{}); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.confirmed[key] = now.Add(networkShareConfirmedFor)
	return done, nil
}

// The shares of both sides. It asks nobody.
func (self *NetworkShareActs) List(ctx context.Context) (*BridgeShareList, error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	return shares.ListShares(ctx)
}

// What the network can share. It asks nobody.
func (self *NetworkShareActs) Candidates(ctx context.Context) ([]*BridgeShareCandidate, error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	return shares.ShareCandidates(ctx)
}

// Makes an invite to the targets. Its code is in the answer and nowhere else.
func (self *NetworkShareActs) Invite(ctx context.Context, request *BridgeShareInviteRequest, check SidecarPresenceCheck) (invite *BridgeShareInvite, err error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	done, err := self.confirm(ctx, "invite", request, func() ([]*ApprovalLine, error) { return self.inviteFacts(request), nil })
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	return shares.Invite(ctx, self.origin(check), request)
}

// What a code offers. It claims nothing and tells nobody.
func (self *NetworkShareActs) Look(ctx context.Context, codeText string) (*BridgeShareOffer, error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	code, err := ParseBridgeShareCode(codeText)
	if err != nil {
		return nil, err
	}
	look, err := shares.LookInvite(ctx, self.origin(nil), code)
	if err != nil {
		return nil, err
	}
	return BridgeShareOfferOf(look), nil
}

// Accepts what Look showed, by that offer's digest.
func (self *NetworkShareActs) Accept(ctx context.Context, codeText string, digest string, check SidecarPresenceCheck) (accepted *BridgeShareAccepted, err error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	code, err := ParseBridgeShareCode(codeText)
	if err != nil {
		return nil, err
	}
	shown, err := hex.DecodeString(digest)
	if err != nil || len(shown) != sha256.Size {
		return nil, fmt.Errorf("%w: an accept sends back the digest of the invite the person was shown", ErrBridgeFileRefused)
	}
	done, err := self.confirm(ctx, "accept", digest, func() ([]*ApprovalLine, error) {
		look, err := shares.LookInvite(ctx, self.origin(nil), code)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(look.Digest, shown) {
			return nil, fmt.Errorf("%w: the invite is another than the person was shown", ErrBridgeFileRefused)
		}
		return shareOfferFacts(BridgeShareOfferOf(look)), nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	return shares.AcceptInvite(ctx, self.origin(check), code, shown)
}

// The share as TurnOn turns it on.
func (self *NetworkShareActs) Preview(ctx context.Context, shareId Id) (*NetworkSharePreview, error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return nil, err
	}
	preview, err := shares.PreviewShare(ctx, self.origin(nil), shareId)
	if err != nil {
		return nil, err
	}
	shown := &NetworkSharePreview{
		ShareId: preview.ShareId, NetworkId: preview.AcceptingNetworkId, Ready: preview.Status == BridgeShareAcceptStatusActive,
		Targets: bridgeShareListTargets(&bridge.BridgeShareTargets{Targets: preview.Targets}), preview: preview,
	}
	if 0 < len(preview.SharePublicKey) {
		shown.KeyFingerprint = FormatBridgeShareKeyFingerprint(preview.SharePublicKey)
	}
	names := self.owner.deviceNames()
	for _, target := range shown.Targets {
		target.HostName = names[target.Host]
	}
	return shown, nil
}

// Turns the share on as shown, for one of BridgeShareLifetimes in seconds. *ApprovalPendingError while a person has to
// approve it first: the same call goes on after that.
func (self *NetworkShareActs) TurnOn(ctx context.Context, shown *NetworkSharePreview, lifetimeSeconds int64, check SidecarPresenceCheck) (err error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return err
	}
	lifetime, err := BridgeShareLifetimeOf(lifetimeSeconds)
	if err != nil {
		return err
	}
	if shown == nil || shown.preview == nil {
		return fmt.Errorf("%w: no share was shown", ErrBridgeFileRefused)
	}
	done, err := self.confirm(ctx, "turn_on", []string{hex.EncodeToString(bridgeSharePreviewDigest(shown.preview)), lifetime.String()}, func() ([]*ApprovalLine, error) {
		return self.previewFacts(shown.preview, lifetime), nil
	})
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = shares.ActivateShare(ctx, self.origin(check), shown.preview, lifetime)
	return err
}

// Lets this device use a share its network took. *ApprovalPendingError as TurnOn's.
func (self *NetworkShareActs) Use(ctx context.Context, shareId Id, check SidecarPresenceCheck) (err error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return err
	}
	done, err := self.confirm(ctx, "use", shareId, self.standingFacts(ctx, shares, HarnessSaveWordShareUsed, "a share of another network is used", shareId))
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = shares.UseShare(ctx, self.origin(check), shareId, BridgeShareUseLifetime)
	return err
}

// Ends a share from this side, or withdraws its invite.
func (self *NetworkShareActs) End(ctx context.Context, shareId Id, check SidecarPresenceCheck) (err error) {
	shares, err := self.owner.NetworkShares()
	if err != nil {
		return err
	}
	done, err := self.confirm(ctx, "end", shareId, self.standingFacts(ctx, shares, HarnessSaveWordShareEnded, "a share ends", shareId))
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = shares.EndShare(ctx, self.origin(check), shareId)
	return err
}

// What an invite shares. Whoever has its code can take it, so nobody can be named yet.
func (self *NetworkShareActs) inviteFacts(request *BridgeShareInviteRequest) []*ApprovalLine {
	targets := &bridge.BridgeShareTargets{}
	for _, target := range request.Targets {
		if target == nil {
			continue
		}
		// one that doesn't read is refused as the invite is made, and says here that it couldn't be read
		prefix, _ := bridgePrefixWire(target.Prefix)
		targets.Targets = append(targets.Targets, &bridge.BridgeShareTarget{
			HostSidecarId: target.Host.Bytes(), Prefix: prefix, Protocol: target.Protocol, Ports: target.Ports,
		})
	}
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordShareInvited, "an invite is made for another network")
		facts.word(ApprovalLineOtherNetwork, ApprovalLineOtherNetwork, HarnessSaveWordCodeHolder, "whoever has the invite's code")
		facts.shared(self.owner.deviceNames(), bridgeShareListTargets(targets))
	})
}

// What another network offers, before this one takes it.
func shareOfferFacts(offer *BridgeShareOffer) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordShareAccepted, "a share of another network is accepted").
			network(ApprovalLineOtherNetwork, offer.SharingNetworkName, offer.SharingNetworkId).shared(nil, offer.Targets)
	})
}

// What a share gives another network once it is on, and until when.
func (self *NetworkShareActs) previewFacts(preview *BridgeSharePreview, lifetime time.Duration) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordShareTurnedOn, "a share with another network is turned on").
			network(ApprovalLineOtherNetwork, "", preview.AcceptingNetworkId).
			shared(self.owner.deviceNames(), bridgeShareListTargets(&bridge.BridgeShareTargets{Targets: preview.Targets})).
			until(self.owner.clock.Now().Add(lifetime).UnixMilli())
		if 0 < len(preview.SharePublicKey) {
			facts.name(ApprovalLineContentHash, FormatBridgeShareKeyFingerprint(preview.SharePublicKey))
		}
	})
}

// A share that stands, as this device's own list has it. One that it doesn't have is there by its id.
func (self *NetworkShareActs) standingFacts(ctx context.Context, shares *BridgeFiler, word string, text string, shareId Id) func() ([]*ApprovalLine, error) {
	return func() ([]*ApprovalLine, error) {
		list, err := shares.ListShares(ctx)
		if err != nil {
			return nil, err
		}
		return harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.part(word, text)
			index := slices.IndexFunc(list.Shares, func(standing *BridgeShareStanding) bool { return standing.ShareId == shareId })
			if index < 0 {
				facts.name(ApprovalLineDetails, shareId.String()).unread(ApprovalLineOtherNetwork).unread(ApprovalLineReaches)
				return
			}
			standing := list.Shares[index]
			switch {
			case standing.NetworkId != (Id{}):
				facts.network(ApprovalLineOtherNetwork, standing.NetworkName, standing.NetworkId)
			case standing.Given:
				facts.word(ApprovalLineOtherNetwork, ApprovalLineOtherNetwork, HarnessSaveWordCodeHolder, "whoever has the invite's code")
			default:
				facts.unread(ApprovalLineOtherNetwork)
			}
			facts.shared(self.owner.deviceNames(), standing.Targets)
		}), nil
	}
}
