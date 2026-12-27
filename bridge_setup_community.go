//go:build !ios_extension && !sidecar_http

// A sidecar role's hand to its VPN component on Community (STORAGE-814 T62; D-SDK-35; §18.6's community row; owner
// decision 816's answer 15; FS-146): a Community network's log, config and gkm live in its local store alone, which api
// neither holds nor projects and which the component reaches neither by sockets nor by the sidecar subprotocol, so the
// role, whenever it runs, hands the component pages read from that store over the device channel's ForwardingCommunity,
// and the component verifies each as it verifies api's (bridge_forward_community.go). The role signs nothing here and
// is trusted with nothing: what it hands is what its store serves it, verbatim.
//
//	when      each witness of the sidecar role (sdk's sidecar_forward_setup.go), before the witness itself, so the
//	          component has followed what the role holds when its pin arrives; never on hosted, where api serves the
//	          component's pages (Pro and Team unchanged), and never once the component answers that api serves them
//	standing  an empty page first: the component's tip, its heads, its newest generation and its page bound
//	store     every page names the log of the store it was read from. A component still anchored in the log of the store
//	          this device left refuses the first, so nothing goes before the hand-off that moves it (owner decision 816)
//	log       the store's projection after the component's tip, a page at a time, each base with its rows, split to the
//	          role's page bytes and the component's: a long log goes a page at a time and none is held past it
//	gkm       the config repo's GroupForms, and the GenRotates past the component's newest generation in the active
//	          group, including its carried ladder, with the DelegationWraps of each to this sidecar's forwarding
//	          Delegations, the setup's and the one in force, verbatim from the store's gkm
//	heads     where the newest base the component took names a head it does not hold: a fresh forwarding head reader
//	          (NewForwardingConfigHeads) reads it from the store's evs at this role's verified state, every answer
//	          spilled to the network's sealed store as it comes (no answer held whole), and the answers are handed
//	          with each request's key (ForwarderCommunityExchangeKey), a frame at a time, ended by a frame that counts
//	          them; the component reads the same head through the same reader over them, so nothing the role read is
//	          trusted. A head past HeadMaxByteCount is not handed, which withholds the component's compile
//	paired    every device the island is paired with, each asked its reach over the pairing route now, within
//	          PairedReachTimeout, and handed with the answer it signed for this device (pairing_statement.go), whole and
//	          in one page; the answer's sockets and token paths stay here. One that did not answer goes by its id
//	          alone, which keeps its last answer, and the part reports incomplete. A network store retires the
//	          pairings, so an empty set goes
//
// A part that fails leaves the others handed and is named in the result's Incomplete; each is handed again at the next
// run. Storage and pairing acts are the person's confirmed acts elsewhere: a run reads and hands, and changes nothing
// of the store, its pairings or its keys. Not on the ios_extension leg, which runs no sidecar role.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A run handed part of what it set out to: the result names what did not go.
var ErrForwardingCommunityIncomplete = errors.New("forwarding community: part of the hand did not go")

// The directory, under the forwarding setup's, a run's head read keeps its pins and spilled answers in, emptied before
// and after each read.
const forwardingCommunityScratchDirectory = "community"

// The hand's part that carries the log, as ForwardingCommunityHandResult.Incomplete names it.
const forwardingCommunityLogPart = "log"

// What a frame's fields take beyond its data: a base, a key, an offset and a total, with their tags.
const forwardingCommunityFrameOverhead = 128

// Tunables of a role's hand.
type ForwardingCommunityHandSettings struct {
	// The role batches up to 256 KiB by default. A larger genesis, entry with its rows, gkm statement or complete
	// set of GroupForms goes alone, within the component's bound.
	PageByteCount int64
	// The bound of one run: 2 min.
	RunTimeout time.Duration
	// The most projection pages of the store one run reads: 4,096.
	RunPageMaxCount int
	// The most gkm statements one run hands: 4,096.
	GkmMaxCount int
	// The most bytes of a head's answers the role reads to hand: 64 MiB, a desktop component's compile cap, past an
	// Apple extension's 10 MiB, whose own read withholds a head past its cap as it would from evs.
	HeadMaxByteCount int64
	// The bound of a paired device's reach answer, and the most paired devices handed: 10 s and 64.
	PairedReachTimeout time.Duration
	PairedMaxCount     int
}

// The defaults, a fresh value each call.
func DefaultForwardingCommunityHandSettings() *ForwardingCommunityHandSettings {
	return &ForwardingCommunityHandSettings{
		PageByteCount:      256 * 1024,
		RunTimeout:         2 * time.Minute,
		RunPageMaxCount:    4096,
		GkmMaxCount:        4096,
		HeadMaxByteCount:   64 * 1024 * 1024,
		PairedReachTimeout: 10 * time.Second,
		PairedMaxCount:     64,
	}
}

// Refuses settings a run cannot go by.
func (self *ForwardingCommunityHandSettings) Validate() error {
	if self.PageByteCount < forwarderCommunityMinPageBytes || self.RunTimeout <= 0 || self.RunPageMaxCount <= 0 || self.GkmMaxCount <= 0 ||
		self.HeadMaxByteCount <= 0 || self.PairedReachTimeout <= 0 || self.PairedMaxCount <= 0 {
		return fmt.Errorf("%w: a forwarding community hand's bounds", errInvalidSettings)
	}
	return nil
}

// The component's take of one page: its standing after it, or its refusal.
type ForwardingCommunityHand func(ctx context.Context, page *ForwarderCommunityPage) (*ForwarderCommunityStanding, error)

// What one run handed.
type ForwardingCommunityHandResult struct {
	// The component's standing after the run's last page, nil before its first answer.
	Standing *ForwarderCommunityStanding
	// What went: entries, gkm statements, head frames and paired frames.
	EntryCount     int
	GkmCount       int
	HeadFrameCount int
	PairedCount    int
	// The parts that did not go. Peer and provider errors stay off the device channel and logs.
	Incomplete []string
}

// Whether the component took what this role's store holds of the log, whatever other part did not go. A pin of that log
// goes to the component only then: it would judge one past what it was handed as withheld from it.
func (self *ForwardingCommunityHandResult) LogHanded() bool {
	return self != nil && self.Standing != nil && self.Standing.Community && !slices.Contains(self.Incomplete, forwardingCommunityLogPart)
}

// One run's state.
type forwardingCommunityRun struct {
	sidecar   *Sidecar
	networkId Id
	identity  *SidecarIdentity
	setup     *sidecarForwardingSetup
	state     *ConfigState
	handle    *StorageStoreHandle
	settings  *ForwardingCommunityHandSettings
	hand      ForwardingCommunityHand
	result    *ForwardingCommunityHandResult
}

// Hands networkId's VPN component what this role's store holds past where the component stands (the file's comment),
// through hand; settings nil is DefaultForwardingCommunityHandSettings. Nothing on hosted, where api serves the
// component, and nothing once the component answers that api serves it. ErrForwardingSetupUnavailable with no setup
// installed for the network; ErrForwardingCommunityIncomplete, beside the result, where a part did not go.
func (self *Sidecar) HandForwardingCommunity(ctx context.Context, networkId Id, settings *ForwardingCommunityHandSettings, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
	if settings == nil {
		settings = DefaultForwardingCommunityHandSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if hand == nil {
		return nil, fmt.Errorf("%w: a hand needs the component's take", errInvalidSettings)
	}
	setup, identity, err := self.forwardingSetupFor(networkId)
	if err != nil {
		return nil, err
	}
	result := &ForwardingCommunityHandResult{}
	mode := self.PairedBridgeStorageMode()
	if mode != StorageModeIsland && mode != StorageModeNetwork {
		// Pro and Team: api serves the component's pages
		return result, nil
	}
	state := setup.sources.Config.State()
	if state == nil || state.NetworkId() != networkId {
		return nil, fmt.Errorf("%w: no verified state for the network", ErrForwardingSetupUnavailable)
	}
	handle := self.CurrentStore()
	if err := handle.Err(); err != nil {
		result.Incomplete = append(result.Incomplete, "store")
		return result, fmt.Errorf("%w: the Community store is unavailable", ErrForwardingCommunityIncomplete)
	}
	ctx, cancel := context.WithTimeout(ctx, settings.RunTimeout)
	defer cancel()
	run := &forwardingCommunityRun{
		sidecar: self, networkId: networkId, identity: identity, setup: setup, state: state, handle: handle, settings: settings, hand: hand, result: result,
	}
	if err := run.send(ctx, &ForwarderCommunityPage{}); err != nil {
		return result, err
	}
	if result.Standing.Hosted {
		return result, nil
	}
	if !result.Standing.Community {
		// the component takes no page before api's marker reached it, which this run's hint asks for
		err := errors.New("the VPN component has not yet heard api's local_store marker")
		run.incomplete("tier")
		return result, fmt.Errorf("%w: %w", ErrForwardingCommunityIncomplete, err)
	}
	causes := []string{}
	for _, part := range []struct {
		name string
		hand func(ctx context.Context, handle *StorageStoreHandle) error
	}{
		{name: forwardingCommunityLogPart, hand: run.handLog},
		{name: "gkm", hand: run.handGkm},
		{name: "head", hand: run.handHead},
		{name: "paired", hand: run.handPaired},
	} {
		if ctx.Err() != nil || !result.Standing.Community {
			run.incomplete(part.name)
			continue
		}
		if err := part.hand(ctx, handle); err != nil {
			run.incomplete(part.name)
			causes = append(causes, fmt.Sprintf("%s: %v", part.name, err))
		}
	}
	if 0 < len(result.Incomplete) {
		return result, fmt.Errorf("%w: %v: %s", ErrForwardingCommunityIncomplete, result.Incomplete, strings.Join(causes, "; "))
	}
	return result, nil
}

// Names a part that did not go.
func (self *forwardingCommunityRun) incomplete(part string) {
	self.result.Incomplete = append(self.result.Incomplete, part)
	self.sidecar.log.Warningf("[bridge]the Community %s did not go to the VPN component", part)
}

// The Genesis chain of the log the run reads: the store's, where it is known, since a device's config follows a store it
// joined a moment after its clients do; the verified state's otherwise.
func (self *forwardingCommunityRun) genesisSha256() []byte {
	if genesisSha256 := self.handle.ref.GenesisSha256; len(genesisSha256) == sha256.Size {
		return bytes.Clone(genesisSha256)
	}
	return self.state.GenesisSha256()
}

// Hands one page, naming the log it is of, and keeps the standing it answers.
func (self *forwardingCommunityRun) send(ctx context.Context, page *ForwarderCommunityPage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ref, active := self.sidecar.storeTracker().activeSelection(self.handle.selection, true)
	identity := self.sidecar.currentIdentity()
	if !active || (ref.Mode != StorageModeIsland && ref.Mode != StorageModeNetwork) ||
		identity == nil || identity.NetworkId != self.networkId || identity.SidecarId != self.identity.SidecarId {
		return fmt.Errorf("%w: the active Community store or identity changed", ErrForwardingCommunityIncomplete)
	}
	if !page.Empty() {
		if self.result.Standing == nil || !self.result.Standing.Community {
			return fmt.Errorf("%w: the component is no longer following Community", ErrForwardingCommunityIncomplete)
		}
		if self.componentByteCount() < page.ByteCount() {
			return fmt.Errorf("%w: a page exceeds the component's current bound", ErrForwardingCommunityIncomplete)
		}
	}
	named := *page
	named.GenesisSha256 = self.genesisSha256()
	standing, err := self.hand(ctx, &named)
	if err != nil {
		return err
	}
	if standing == nil || standing.Community && (standing.Hosted || standing.PageByteCount < forwarderCommunityMinPageBytes) {
		return errors.New("the component answered no usable standing")
	}
	self.result.Standing = standing
	if !page.Empty() && !standing.Community {
		return fmt.Errorf("%w: the component stopped following Community", ErrForwardingCommunityIncomplete)
	}
	return nil
}

// The most bytes a page of this run carries: the role's bound, within the component's.
func (self *forwardingCommunityRun) pageByteCount() int64 {
	if bound := self.result.Standing.PageByteCount; 0 < bound {
		return min(self.settings.PageByteCount, bound)
	}
	return self.settings.PageByteCount
}

// The component's own bound on a page, the most one base with its rows may take.
func (self *forwardingCommunityRun) componentByteCount() int64 {
	return min(self.result.Standing.PageByteCount, max(self.settings.PageByteCount, DefaultForwarderCommunitySettings().ForwardingCommunityPageByteCount))
}

// The file's log row, from the store's log client.
func (self *forwardingCommunityRun) handLog(ctx context.Context, handle *StorageStoreHandle) error {
	logClient, err := handle.LogClient()
	if err != nil {
		return err
	}
	count, err := forwardingCommunityHandLog(ctx, logClient, self.result.Standing.Tip.GetVersion(), self.pageByteCount(), self.componentByteCount(),
		self.settings.RunPageMaxCount, self.send)
	self.result.EntryCount += count
	return err
}

// The file's log row over reader: its pages after `after`, each base with its rows, split to pageByteCount and held
// to componentByteCount, each sent. Answers how many entries went.
func forwardingCommunityHandLog(ctx context.Context, reader ConfigProjectionReader, after uint64, pageByteCount int64, componentByteCount int64,
	pageMaxCount int, send func(ctx context.Context, page *ForwarderCommunityPage) error) (int, error) {
	count := 0
	page := &ForwarderCommunityPage{}
	flush := func() error {
		if page.Empty() {
			return nil
		}
		if err := send(ctx, page); err != nil {
			return err
		}
		count += len(page.Entries)
		page = &ForwarderCommunityPage{}
		return nil
	}
	for pages := 0; pages < pageMaxCount; pages += 1 {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		projection, err := reader.ReadConfigProjection(ctx, after)
		if err != nil {
			return count, err
		}
		if projection == nil || (projection.More && len(projection.Entries) == 0) {
			return count, fmt.Errorf("the store's projection made no progress after %d", after)
		}
		if after == 0 {
			if componentByteCount < int64(len(projection.SignedGenesis)) {
				return count, errors.New("the signed genesis exceeds the component's page bound")
			}
			page.SignedGenesis = projection.SignedGenesis
		}
		rows := make(map[[sha256.Size]byte][]byte, len(projection.Rows))
		for _, body := range projection.Rows {
			rows[sha256.Sum256(body)] = body
		}
		for _, entryBytes := range projection.Entries {
			entry := &bridge.AuthEntry{}
			if err := proto.Unmarshal(entryBytes, entry); err != nil {
				return count, fmt.Errorf("an entry the store served after %d does not decode: %w", after, err)
			}
			if entry.GetN() <= after {
				return count, fmt.Errorf("the store's projection did not advance past %d", after)
			}
			var entryRows []byte
			if entry.GetKind() == bridge.AuthEntryKindBase {
				_, header, err := configParseBase(entry)
				if err != nil || len(header.GetRowsSha256()) != sha256.Size {
					return count, fmt.Errorf("the base the store served at %d does not parse", entry.GetN())
				}
				body, found := rows[[sha256.Size]byte(header.GetRowsSha256())]
				if !found {
					return count, fmt.Errorf("the store served the base at %d without its rows", entry.GetN())
				}
				entryRows = body
			}
			size := int64(len(entryBytes) + len(entryRows))
			if !page.Empty() && pageByteCount < page.ByteCount()+size {
				if err := flush(); err != nil {
					return count, err
				}
			}
			if componentByteCount < page.ByteCount()+size {
				return count, fmt.Errorf("the entry at %d, with its rows, is past the component's page of %d bytes", entry.GetN(), componentByteCount)
			}
			page.Entries = append(page.Entries, entryBytes)
			if entryRows != nil {
				page.Rows = append(page.Rows, entryRows)
			}
			after = entry.GetN()
		}
		// Do not retain the previous projection's buffers while reading its successor.
		if err := flush(); err != nil {
			return count, err
		}
		if !projection.More {
			return count, nil
		}
	}
	return count, fmt.Errorf("the store's log continues past this run's %d pages", pageMaxCount)
}

// The forwarding Delegations whose wraps the component opens: the setup's, and the one in force for this sidecar.
func (self *forwardingCommunityRun) delegationIds() ([][]byte, error) {
	ids := [][]byte{}
	record, err := self.sidecar.forwardingSetupRecordIn(self.setup, self.state)
	if err != nil {
		return nil, err
	}
	if record != nil && len(record.DelegationId) == sha256.Size {
		ids = append(ids, bytes.Clone(record.DelegationId))
	}
	if liveId, _, live := self.state.ForwardingKey(self.identity.SidecarId); live && len(liveId) == sha256.Size &&
		!slices.ContainsFunc(ids, func(id []byte) bool { return bytes.Equal(id, liveId) }) {
		ids = append(ids, bytes.Clone(liveId))
	}
	return ids, nil
}

// The file's gkm row, from the store's gkm.
func (self *forwardingCommunityRun) handGkm(ctx context.Context, handle *StorageStoreHandle) error {
	configRepoId, err := IdFromBytes(self.state.Genesis().GetConfigRepoId())
	if err != nil {
		return fmt.Errorf("the genesis names no config repo: %w", err)
	}
	delegationIds, err := self.delegationIds()
	if err != nil {
		return err
	}
	endpoint := handle.Gkm()
	if !endpoint.PeerAuthenticated {
		return errors.New("the Community store has no peer-authenticated gkm endpoint")
	}
	serviceSettings := self.sidecar.settings.Gkm
	if serviceSettings == nil {
		serviceSettings = DefaultGkmSettings()
	}
	bounded := *serviceSettings
	bounded.ReplyMaxByteCount = min(bounded.ReplyMaxByteCount, self.componentByteCount())
	api, err := NewGkmApi(&GkmApiArgs{
		GkmUrl: endpoint.Url, Transport: endpoint.Transport, PeerAuthenticated: true,
		Settings: &bounded, Clock: self.sidecar.clock,
	})
	if err != nil {
		return err
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: configRepoId, Role: GkmScopeRoleRead}})
	// Without a form the config has only its original group. A handoff reads
	// existing keys and never asks the follower to make the repo writable.
	originalGroup := func() Id {
		if keys := self.sidecar.configKeys(); keys != nil {
			if key := keys.ConfigKeyAt(1); key != nil && key.RepoId() == configRepoId {
				return key.GroupId()
			}
		}
		return Id{}
	}
	count, err := forwardingCommunityHandGkm(ctx, api, self.state, originalGroup, delegationIds, self.result.Standing.NewestGeneration,
		self.settings.GkmMaxCount, self.pageByteCount(), self.componentByteCount(), self.send)
	self.result.GkmCount += count
	return err
}

// Hands the ordered forms and the active group's generations through the first empty
// listing. A re-form carries prior Signed rotations unchanged. Only their listing and
// the deliveries use the new group. The component independently judges the chain.
func forwardingCommunityHandGkm(ctx context.Context, gkm ForwarderGkm, state *ConfigState, originalGroup func() Id, delegationIds [][]byte, since uint64,
	maxCount int, pageByteCount int64, componentByteCount int64, send func(ctx context.Context, page *ForwarderCommunityPage) error) (int, error) {
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return 0, err
	}
	if len(delegationIds) == 0 {
		return 0, errors.New("this sidecar holds no forwarding Delegation to open wraps for")
	}
	count := 0
	page := &ForwarderCommunityPage{}
	var pageBytes int64
	flush := func() error {
		if len(page.Gkm) == 0 {
			return nil
		}
		if err := send(ctx, page); err != nil {
			return err
		}
		count += len(page.Gkm)
		page = &ForwarderCommunityPage{}
		pageBytes = 0
		return nil
	}
	add := func(data []byte, keepFormsTogether bool, serving []byte) error {
		if maxCount <= count+len(page.Gkm) {
			return fmt.Errorf("past %d gkm statements", maxCount)
		}
		size := int64(len(data))
		if int64(len(serving)) > componentByteCount-size {
			return errors.New("a gkm statement exceeds the component's page bound")
		}
		// The component replaces the entire ordered form list in one write. Keep it together even when it must
		// travel alone. A carried rotation's serving group costs bytes again after a flush.
		if keepFormsTogether {
			if pageBytes > componentByteCount-size {
				return errors.New("the config's GroupForms exceed the component's page bound")
			}
		} else {
			extra := max(0, len(serving)-len(page.GkmGroup))
			if pageBytes > min(pageByteCount, componentByteCount)-size-int64(extra) {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		if len(page.GkmGroup) == 0 {
			page.GkmGroup = serving
			pageBytes += int64(len(serving))
		}
		page.Gkm = append(page.Gkm, data)
		pageBytes += size
		return nil
	}
	forms, err := gkm.Forms(ctx, configRepoId)
	if err != nil {
		return 0, fmt.Errorf("the config's GroupForms: %w", err)
	}
	// Preserve the complete form set in order. Only its newest form chooses
	// the holder path. The older groups can be offline after a site loss.
	var groupId Id
	var making *GkmGroupFormFacts
	for i, signed := range forms.GetForms() {
		form := &protocol.GroupForm{}
		if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_GROUP_FORM ||
			proto.Unmarshal(signed.GetBody(), form) != nil || !bytes.Equal(form.GetRepoId(), configRepoId.Bytes()) {
			return count, errors.New("the store returned an unrelated config group form")
		}
		data, err := gkmSignedBytes(signed)
		if err != nil {
			return count, err
		}
		if err := add(data, true, nil); err != nil {
			return count, err
		}
		if i == len(forms.GetForms())-1 {
			verified, err := gkmParseGroupForm(state, configRepoId, signed)
			if err != nil {
				return count, err
			}
			verdict, err := gkmJudgeFormSigner(state, configRepoId, verified)
			if err != nil {
				return count, err
			}
			if verdict.Refused {
				return count, errors.New("the config group form signer was refused")
			}
			groupId = verified.groupId
			making = &GkmGroupFormFacts{GroupId: groupId, PreviousGroupId: verified.previousGroupId, Generation: verified.generation}
		}
	}
	if making == nil {
		groupId = originalGroup()
	}
	if groupId == (Id{}) {
		return count, errors.New("the config group is unavailable")
	}
	formMaking := func() (*GkmGroupFormFacts, error) { return making, nil }
	// Generations returns a bounded prefix without a More bit. Only an empty
	// reply ends the walk. Every nonempty reply spends the run's statement budget.
	after := since
	for {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		generations, err := gkm.Generations(ctx, configRepoId, groupId, after)
		if err != nil {
			return count, fmt.Errorf("the config group generations: %w", err)
		}
		if len(generations.GetGenerations()) == 0 {
			break
		}
		for _, signed := range generations.GetGenerations() {
			generation := after + 1
			body, err := gkmSignedBytes(signed)
			if err != nil {
				return count, err
			}
			parsed, err := GkmParseServedGeneration(body, configRepoId, groupId, generation, formMaking, GkmIdentityKeys(state))
			if err != nil {
				return count, err
			}
			if generation == 0 || !bytes.Equal(parsed.Rotate.GetRepoId(), configRepoId.Bytes()) {
				return count, errors.New("the store returned an unrelated config rotation")
			}
			// Only a carried statement needs the listing id. Its signed group stays untouched.
			var serving []byte
			if !bytes.Equal(parsed.Rotate.GetGroupId(), groupId.Bytes()) {
				serving = groupId.Bytes()
			}
			if err := add(body, false, serving); err != nil {
				return count, err
			}
			for _, delegationId := range delegationIds {
				wraps, err := gkm.Wraps(ctx, configRepoId, groupId, generation, &GkmWrapsQuery{Recipient: forwarderWrapRecipient(delegationId)})
				if err != nil {
					// An empty reply leaves a delivery pending. A failed read needs another run.
					return count, fmt.Errorf("the config delegation wraps: %w", err)
				}
				for _, wrap := range wraps.GetWraps() {
					if bridge.SignedType(wrap.GetType()) != bridge.SignedType_SIGNED_DELEGATION_WRAP {
						continue
					}
					body := &protocol.DelegationWrap{}
					if proto.Unmarshal(wrap.GetBody(), body) != nil || !bytes.Equal(body.GetWrap().GetGroupId(), groupId.Bytes()) ||
						body.GetWrap().GetGeneration() != generation || !bytes.Equal(body.GetWrap().GetRecipient(), delegationId) {
						return count, errors.New("the store returned an unrelated delegation wrap")
					}
					data, err := gkmSignedBytes(wrap)
					if err != nil {
						return count, err
					}
					if err := add(data, false, nil); err != nil {
						return count, err
					}
				}
			}
			after = generation
		}
		if err := flush(); err != nil {
			return count, err
		}
	}
	err = flush()
	return count, err
}

// One answer the head read was given: its request's key, and its bytes, spilled to the sealed store.
type forwardingCommunityExchange struct {
	key  [sha256.Size]byte
	blob *Blob
}

// The store's evs transport for one head read, keeping each 200 answer with its request's key (the file's heads row).
// A peer-authenticated store takes no token, so the Authorization the reader sets is dropped before the stream.
type forwardingCommunityRecorder struct {
	transport           http.RoundTripper
	peerAuthenticated   bool
	store               SidecarStore
	budget              *BlobBudget
	maxByteCount        int64
	requestMaxByteCount int64

	stateLock sync.Mutex
	exchanges []*forwardingCommunityExchange
	byteCount int64
}

// Forwards one EVS read and records its successful response for the component's replay.
func (self *forwardingCommunityRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := forwarderCommunityRequestBody(request, self.requestMaxByteCount)
	if err != nil {
		return nil, err
	}
	key := ForwarderCommunityExchangeKey(request.Method, request.URL, body)
	out := request.Clone(request.Context())
	out.Body, out.ContentLength, out.GetBody = http.NoBody, 0, nil
	if 0 < len(body) {
		out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		out.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
	}
	if self.peerAuthenticated {
		out.Header.Del("Authorization")
	}
	response, err := self.transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		// the read's own retry or failure: nothing to hand
		return response, nil
	}
	self.stateLock.Lock()
	left := self.maxByteCount - self.byteCount
	self.stateLock.Unlock()
	blob, err := CopyToBlob(self.store, self.budget, response.Body, max(0, left))
	response.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("a head's answers past what one run hands, %d bytes: %w", self.maxByteCount, err)
	}
	self.stateLock.Lock()
	// a request asked again, a retry's, is answered by its newest answer
	self.exchanges = slices.DeleteFunc(self.exchanges, func(exchange *forwardingCommunityExchange) bool {
		if exchange.key != key {
			return false
		}
		self.byteCount -= exchange.blob.Size()
		exchange.blob.Close()
		return true
	})
	self.exchanges = append(self.exchanges, &forwardingCommunityExchange{key: key, blob: blob})
	self.byteCount += blob.Size()
	self.stateLock.Unlock()
	response.Body = blob.Reader()
	response.ContentLength = blob.Size()
	response.Header.Del("Content-Length")
	return response, nil
}

// The exchanges kept, in order.
func (self *forwardingCommunityRecorder) recorded() []*forwardingCommunityExchange {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.exchanges)
}

// Closes every answer kept.
func (self *forwardingCommunityRecorder) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, exchange := range self.exchanges {
		exchange.blob.Close()
	}
	self.exchanges = nil
}

// What one head's read and hand is over (the file's heads row).
type forwardingCommunityHeadArgs struct {
	NetworkId Id
	// S, the role's own sidecar, which the component's reader is built for too.
	SidecarId    Id
	ConfigRepoId Id
	RepoKeyAt    func(generation uint64) *EvsRepoKey
	// The state the role reads the head at, and the base whose head it is.
	Anchor ConfigHeadAnchor
	Wanted ForwarderCommunityBase
	// Where the read keeps its pins and spills its answers, emptied before and after.
	Scratch SidecarStore
	// The store's evs.
	EvsUrl            string
	Transport         http.RoundTripper
	PeerAuthenticated bool
	Token             EvsServiceTokenFunction
	HeadMaxByteCount  int64
	PageByteCount     int64
	Clock             Clock
	Log               Logger
}

// The file's heads row, from the store's evs.
func (self *forwardingCommunityRun) handHead(ctx context.Context, handle *StorageStoreHandle) error {
	wanted := self.result.Standing.Wanted
	if wanted == nil {
		return nil
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return errors.New("no config follower reads the head")
	}
	anchor := follower.VerifiedState()
	if anchor == nil {
		return errors.New("no verified state to read the head at")
	}
	configRepoId, err := IdFromBytes(anchor.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	parent, err := self.sidecar.LocalStore().Directory(forwardingSetupDirectory, forwardingSetupClass)
	if err != nil {
		return err
	}
	scratch, err := parent.Directory(forwardingCommunityScratchDirectory, "")
	if err != nil {
		return err
	}
	endpoint := handle.Evs()
	count, err := forwardingCommunityHandHead(ctx, &forwardingCommunityHeadArgs{
		NetworkId:         self.networkId,
		SidecarId:         self.identity.SidecarId,
		ConfigRepoId:      configRepoId,
		RepoKeyAt:         follower.RepoKeyAt,
		Anchor:            anchor,
		Wanted:            *wanted,
		Scratch:           scratch,
		EvsUrl:            endpoint.Url,
		Transport:         endpoint.Transport,
		PeerAuthenticated: endpoint.PeerAuthenticated,
		Token:             endpoint.Token,
		HeadMaxByteCount:  self.settings.HeadMaxByteCount,
		PageByteCount:     self.pageByteCount(),
		Clock:             self.sidecar.clock,
		Log:               self.sidecar.log,
	}, self.send)
	self.result.HeadFrameCount += count
	return err
}

// The file's heads row over args: a fresh forwarding head reader reads the wanted head at the anchor through a
// recorder, and its answers go a frame at a time, in pages of args.PageByteCount, each sent, ended by the frame that
// counts them. Answers how many frames went.
func forwardingCommunityHandHead(ctx context.Context, args *forwardingCommunityHeadArgs,
	send func(ctx context.Context, page *ForwarderCommunityPage) error) (int, error) {
	// a fresh read, as the component's own is: nothing an earlier one kept stands in it
	if err := forwardingCommunityEmpty(args.Scratch); err != nil {
		return 0, err
	}
	defer forwardingCommunityEmpty(args.Scratch)
	recorder := &forwardingCommunityRecorder{
		transport:           args.Transport,
		peerAuthenticated:   args.PeerAuthenticated,
		store:               args.Scratch,
		budget:              NewBlobBudget(0),
		maxByteCount:        args.HeadMaxByteCount,
		requestMaxByteCount: DefaultForwarderCommunitySettings().RequestMaxByteCount,
	}
	defer recorder.close()
	token := args.Token
	if token == nil {
		// a peer-authenticated store's: the recorder drops what the reader presents
		token = func(ctx context.Context, resource string, scopes []string) (string, error) {
			return "peer", nil
		}
	}
	readSettings := DefaultForwardingConfigHeadsSettings(DefaultForwarderSettings(ForwarderHostDesktop))
	readSettings.Heads.HeadMaxByteCount = args.HeadMaxByteCount
	reader, err := NewForwardingConfigHeads(&ForwardingConfigHeadsArgs{
		NetworkId:    args.NetworkId,
		SidecarId:    args.SidecarId,
		ConfigRepoId: args.ConfigRepoId,
		RepoKeyAt:    args.RepoKeyAt,
		Store:        args.Scratch,
		EvsUrl:       args.EvsUrl,
		Transport:    recorder,
		ServiceToken: token,
		Settings:     readSettings,
		Clock:        args.Clock,
		Log:          args.Log,
	})
	if err != nil {
		return 0, err
	}
	if _, err := reader.ReadConfigHeadAtAnchor(ctx, args.Wanted.Version, args.Wanted.Chain[:], args.Anchor); err != nil {
		return 0, fmt.Errorf("the head at config version %d: %w", args.Wanted.Version, err)
	}
	exchanges := recorder.recorded()
	count := 0
	page := &ForwarderCommunityPage{}
	flush := func() error {
		if page.Empty() {
			return nil
		}
		if err := send(ctx, page); err != nil {
			return err
		}
		count += len(page.Heads)
		page = &ForwarderCommunityPage{}
		return nil
	}
	buffer := make([]byte, args.PageByteCount-forwardingCommunityFrameOverhead)
	for i, exchange := range exchanges {
		total := exchange.blob.Size()
		for offset := int64(0); offset == 0 || offset < total; {
			n, err := exchange.blob.ReadAt(buffer[:min(int64(len(buffer)), total-offset)], offset)
			if err != nil && !(errors.Is(err, io.EOF) && offset+int64(n) == total) {
				return count, err
			}
			// the frame holds a copy of its data, so the buffer reads on
			frame := (&ForwarderCommunityHeadFrame{
				Base: args.Wanted, Key: exchange.key, Offset: offset, Data: buffer[:n], Total: total, Begin: i == 0 && offset == 0,
			}).Marshal()
			if !page.Empty() && args.PageByteCount < page.ByteCount()+int64(len(frame)) {
				if err := flush(); err != nil {
					return count, err
				}
			}
			page.Heads = append(page.Heads, frame)
			offset += int64(n)
			if n == 0 {
				break
			}
		}
	}
	last := (&ForwarderCommunityHeadFrame{Base: args.Wanted, ExchangeCount: len(exchanges)}).Marshal()
	if !page.Empty() && args.PageByteCount < page.ByteCount()+int64(len(last)) {
		if err := flush(); err != nil {
			return count, err
		}
	}
	page.Heads = append(page.Heads, last)
	err = flush()
	return count, err
}

// Removes every record of store.
func forwardingCommunityEmpty(store SidecarStore) error {
	entries, err := store.List("")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := store.Remove(entry.Name); err != nil {
			return err
		}
	}
	return nil
}

// The file's paired row: every device this island is paired with, in one page, each asked its reach now and handed with
// the answer it signed. A device that does not answer, or whose answer is not signed, goes by its id alone, so the
// component keeps its last answer and drops every device the page does not name.
func (self *forwardingCommunityRun) handPaired(ctx context.Context, handle *StorageStoreHandle) error {
	var peers []PairedPeer
	if handle.Ref().Mode == StorageModeIsland {
		peers = self.sidecar.PairedPeers()
	}
	slices.SortFunc(peers, func(a PairedPeer, b PairedPeer) int { return a.SidecarId.Cmp(b.SidecarId) })
	return forwardingCommunityHandPaired(ctx, peers, self.settings, self.componentByteCount(), self.sidecar.IslandPairReach,
		func(ctx context.Context, page *ForwarderCommunityPage, answeredCount int) error {
			if err := self.send(ctx, page); err != nil {
				return err
			}
			self.result.PairedCount += answeredCount
			return nil
		})
}

// Hands peers' answers as one page, with how many of them answered: a set past the settings' count or the component's
// bytes goes without its last devices, whose routes the component then drops. An error names what did not go whole,
// after the page went.
func forwardingCommunityHandPaired(ctx context.Context, peers []PairedPeer, settings *ForwardingCommunityHandSettings, maxByteCount int64,
	reach func(ctx context.Context, peerId Id) (*PairReach, error), send func(ctx context.Context, page *ForwarderCommunityPage, answeredCount int) error,
) error {
	if len(peers) == 0 {
		return send(ctx, &ForwarderCommunityPage{Paired: [][]byte{nil}}, 0)
	}
	leftCount := max(0, len(peers)-settings.PairedMaxCount)
	peers = peers[:len(peers)-leftCount]
	// asked at once, so one device that is off costs the run its own bound alone
	signed, refusals := make([][]byte, len(peers)), make([]error, len(peers))
	answers := sync.WaitGroup{}
	for i, peer := range peers {
		answers.Go(func() {
			askCtx, cancel := context.WithTimeout(ctx, settings.PairedReachTimeout)
			defer cancel()
			answer, err := reach(askCtx, peer.SidecarId)
			switch {
			case err != nil:
				refusals[i] = err
			case answer == nil || len(answer.Signed) == 0:
				refusals[i] = errors.New("its answer is not signed")
			default:
				signed[i] = answer.Signed
			}
		})
	}
	answers.Wait()
	page := &ForwarderCommunityPage{}
	answeredCount, silentCount, byteCount := 0, 0, int64(0)
	for i, peer := range peers {
		frame := (&ForwarderCommunityPairedFrame{SidecarId: peer.SidecarId, SignedReach: signed[i]}).Marshal()
		if maxByteCount < byteCount+int64(len(frame)) {
			leftCount += len(peers) - i
			break
		}
		byteCount += int64(len(frame))
		page.Paired = append(page.Paired, frame)
		if len(signed[i]) == 0 {
			silentCount += 1
		} else {
			answeredCount += 1
		}
	}
	if len(page.Paired) == 0 {
		page.Paired = [][]byte{nil}
	}
	if err := send(ctx, page, answeredCount); err != nil {
		return err
	}
	if silentCount != 0 {
		first := slices.IndexFunc(refusals, func(err error) bool { return err != nil })
		return fmt.Errorf("%d paired devices did not answer and %d did not fit, first %s: %w", silentCount, leftCount, peers[first].SidecarId, refusals[first])
	}
	if leftCount != 0 {
		return fmt.Errorf("%d paired devices did not fit", leftCount)
	}
	return nil
}
