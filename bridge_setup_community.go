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
//	log       the store's projection after the component's tip, a page at a time, each base with its rows, split to the
//	          role's page bytes and the component's: a long log goes a page at a time and none is held past it
//	gkm       the config repo's GroupForms, and the GenRotates past the component's newest generation in each group
//	          the forms and the current config key name, with the DelegationWraps of each to this sidecar's forwarding
//	          Delegations, the setup's and the one in force, verbatim from the store's gkm
//	heads     where the newest base the component took names a head it does not hold: a fresh forwarding head reader
//	          (NewForwardingConfigHeads) reads it from the store's evs at this role's verified state, every answer
//	          spilled to the network's sealed store as it comes (no answer held whole), and the answers are handed
//	          with each request's key (ForwarderCommunityExchangeKey), a frame at a time, ended by a frame that counts
//	          them; the component reads the same head through the same reader over them, so nothing the role read is
//	          trusted. A head past HeadMaxByteCount is not handed, which withholds the component's compile
//	paired    each paired device's reach answer, asked by IslandPairReach within PairedReachTimeout; one that does not
//	          answer keeps its last at the component; the whole set otherwise, none for no paired device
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

// What a frame's fields take beyond its data: a base, a key, an offset and a total, with their tags.
const forwardingCommunityFrameOverhead = 128

// Tunables of a role's hand.
type ForwardingCommunityHandSettings struct {
	// The most bytes the role puts in one page, below the component's own bound: 256 KiB, so a long log goes a page at a
	// time and no page is held whole past it; a base whose rows are larger goes alone, within the component's bound.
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
	if self.PageByteCount < 4096 || self.RunTimeout <= 0 || self.RunPageMaxCount <= 0 || self.GkmMaxCount <= 0 ||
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
	// The parts that did not go, and why; each goes again at the next run.
	Incomplete []string
}

// One run's state.
type forwardingCommunityRun struct {
	sidecar   *Sidecar
	networkId Id
	identity  *SidecarIdentity
	setup     *sidecarForwardingSetup
	state     *ConfigState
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
	if self.StorageMode() == StorageModeHosted {
		// Pro and Team: api serves the component's pages
		return result, nil
	}
	state := setup.sources.Config.State()
	if state == nil {
		return nil, fmt.Errorf("%w: no verified state", ErrForwardingSetupUnavailable)
	}
	ctx, cancel := context.WithTimeout(ctx, settings.RunTimeout)
	defer cancel()
	run := &forwardingCommunityRun{
		sidecar: self, networkId: networkId, identity: identity, setup: setup, state: state, settings: settings, hand: hand, result: result,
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
		run.incomplete("tier", err)
		return result, fmt.Errorf("%w: %w", ErrForwardingCommunityIncomplete, err)
	}
	handle := self.CurrentStore()
	if err := handle.Err(); err != nil {
		run.incomplete("store", err)
		return result, fmt.Errorf("%w: the store: %w", ErrForwardingCommunityIncomplete, err)
	}
	for _, part := range []struct {
		name string
		hand func(ctx context.Context, handle *StorageStoreHandle) error
	}{
		{"log", run.handLog},
		{"gkm", run.handGkm},
		{"head", run.handHead},
		{"paired", run.handPaired},
	} {
		if err := part.hand(ctx, handle); err != nil {
			run.incomplete(part.name, err)
		}
	}
	if 0 < len(result.Incomplete) {
		return result, fmt.Errorf("%w: %v", ErrForwardingCommunityIncomplete, result.Incomplete)
	}
	return result, nil
}

// Names a part that did not go.
func (self *forwardingCommunityRun) incomplete(part string, err error) {
	self.result.Incomplete = append(self.result.Incomplete, part+": "+err.Error())
	self.sidecar.log.Warningf("[bridge]%s the Community %s did not go to the VPN component: %v", self.networkId, part, err)
}

// Hands one page and keeps the standing it answers.
func (self *forwardingCommunityRun) send(ctx context.Context, page *ForwarderCommunityPage) error {
	standing, err := self.hand(ctx, page)
	if err != nil {
		return err
	}
	if standing == nil {
		return errors.New("the component answered no standing")
	}
	self.result.Standing = standing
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
	if bound := self.result.Standing.PageByteCount; 0 < bound {
		return bound
	}
	return self.settings.PageByteCount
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
		projection, err := reader.ReadConfigProjection(ctx, after)
		if err != nil {
			return count, err
		}
		if after == 0 && 0 < len(projection.SignedGenesis) && len(page.SignedGenesis) == 0 {
			page.SignedGenesis = projection.SignedGenesis
		}
		if len(projection.Entries) == 0 {
			break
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
		if !projection.More {
			break
		}
	}
	return count, flush()
}

// The forwarding Delegations whose wraps the component opens: the setup's, and the one in force for this sidecar.
func (self *forwardingCommunityRun) delegationIds() ([][]byte, error) {
	ids := [][]byte{}
	record, err := self.sidecar.loadForwardingSetupRecord(self.setup)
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
func (self *forwardingCommunityRun) handGkm(ctx context.Context, _ *StorageStoreHandle) error {
	configRepoId, err := IdFromBytes(self.state.Genesis().GetConfigRepoId())
	if err != nil {
		return fmt.Errorf("the genesis names no config repo: %w", err)
	}
	delegationIds, err := self.delegationIds()
	if err != nil {
		return err
	}
	args, err := self.sidecar.GkmApiArgs()
	if err != nil {
		return err
	}
	api, err := NewGkmApi(args)
	if err != nil {
		return err
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: configRepoId, Role: GkmScopeRoleRead}})
	groupIds := []Id{}
	if configKeys := self.sidecar.configKeys(); configKeys != nil {
		if repoKey, err := configKeys.CurrentConfigKey(ctx); err == nil && repoKey != nil {
			groupIds = append(groupIds, repoKey.GroupId())
		}
	}
	count, err := forwardingCommunityHandGkm(ctx, api, configRepoId, groupIds, delegationIds, self.result.Standing.NewestGeneration,
		self.settings.GkmMaxCount, self.pageByteCount(), self.send)
	self.result.GkmCount += count
	return err
}

// The file's gkm row over gkm: the config repo's GroupForms, all of them in the first page in gkm's order, then the
// GenRotates past since in each group of groupIds and of the forms, each with its DelegationWraps to delegationIds, in
// pages of pageByteCount, each sent. Answers how many statements went.
func forwardingCommunityHandGkm(ctx context.Context, gkm ForwarderGkm, configRepoId Id, groupIds []Id, delegationIds [][]byte, since uint64,
	maxCount int, pageByteCount int64, send func(ctx context.Context, page *ForwarderCommunityPage) error) (int, error) {
	if len(delegationIds) == 0 {
		return 0, errors.New("this sidecar holds no forwarding Delegation to open wraps for")
	}
	statements := [][]byte{}
	add := func(signed *bridge.Signed) error {
		if maxCount <= len(statements) {
			return fmt.Errorf("past %d gkm statements", maxCount)
		}
		signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			return err
		}
		statements = append(statements, signedBytes)
		return nil
	}
	forms, err := gkm.Forms(ctx, configRepoId)
	if err != nil {
		return 0, fmt.Errorf("the config's GroupForms: %w", err)
	}
	formCount := len(forms.GetForms())
	groups := slices.Clone(groupIds)
	addGroup := func(groupIdBytes []byte) {
		if groupId, err := IdFromBytes(groupIdBytes); err == nil && !slices.Contains(groups, groupId) {
			groups = append(groups, groupId)
		}
	}
	for _, signed := range forms.GetForms() {
		if err := add(signed); err != nil {
			return 0, err
		}
		form := &protocol.GroupForm{}
		if proto.Unmarshal(signed.GetBody(), form) == nil {
			addGroup(form.GetGroupId())
			addGroup(form.GetPreviousGroupId())
		}
	}
	for _, groupId := range groups {
		generations, err := gkm.Generations(ctx, configRepoId, groupId, since)
		if err != nil {
			if gkmError, ok := GkmErrorOf(err); ok && gkmError.RefusesNothing() {
				continue
			}
			return 0, fmt.Errorf("the generations of %s after %d: %w", groupId, since, err)
		}
		for i, signed := range generations.GetGenerations() {
			if err := add(signed); err != nil {
				return 0, err
			}
			generation := since + 1 + uint64(i)
			for _, delegationId := range delegationIds {
				wraps, err := gkm.Wraps(ctx, configRepoId, groupId, generation, &GkmWrapsQuery{Recipient: forwarderWrapRecipient(delegationId)})
				if err != nil {
					// a generation with no wrap of this Delegation's yet opens at a later run
					continue
				}
				for _, wrap := range wraps.GetWraps() {
					if bridge.SignedType(wrap.GetType()) != bridge.SignedType_SIGNED_DELEGATION_WRAP {
						continue
					}
					if err := add(wrap); err != nil {
						return 0, err
					}
				}
			}
		}
	}
	count := 0
	page := &ForwarderCommunityPage{}
	for i, signedBytes := range statements {
		// the forms go together, as the component keeps them whole
		if formCount <= i && !page.Empty() && pageByteCount < page.ByteCount()+int64(len(signedBytes)) {
			if err := send(ctx, page); err != nil {
				return count, err
			}
			count += len(page.Gkm)
			page = &ForwarderCommunityPage{}
		}
		page.Gkm = append(page.Gkm, signedBytes)
	}
	if page.Empty() {
		return count, nil
	}
	if err := send(ctx, page); err != nil {
		return count, err
	}
	return count + len(page.Gkm), nil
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
	buffer := make([]byte, max(4096, args.PageByteCount-forwardingCommunityFrameOverhead))
	for _, exchange := range exchanges {
		total := exchange.blob.Size()
		for offset := int64(0); offset == 0 || offset < total; {
			n, err := exchange.blob.ReadAt(buffer[:min(int64(len(buffer)), total-offset)], offset)
			if err != nil && !(errors.Is(err, io.EOF) && offset+int64(n) == total) {
				return count, err
			}
			// the frame holds a copy of its data, so the buffer reads on
			frame := (&ForwarderCommunityHeadFrame{Base: args.Wanted, Key: exchange.key, Offset: offset, Data: buffer[:n], Total: total}).Marshal()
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
	return count, flush()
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

// The file's paired row, from this island's pairings.
func (self *forwardingCommunityRun) handPaired(ctx context.Context, _ *StorageStoreHandle) error {
	peers := self.sidecar.PairedPeers()
	if self.settings.PairedMaxCount < len(peers) {
		peers = peers[:self.settings.PairedMaxCount]
	}
	page := &ForwarderCommunityPage{Paired: forwardingCommunityPairedFrames(ctx, peers, self.sidecar.IslandPairReach, self.settings.PairedReachTimeout)}
	if err := self.send(ctx, page); err != nil {
		return err
	}
	self.result.PairedCount += len(page.Paired)
	return nil
}

// An unanswered peer keeps its last reach state. An explicit pairing refusal removes the peer from the snapshot.
func forwardingCommunityPairedFrames(ctx context.Context, peers []PairedPeer, reach func(ctx context.Context, peerId Id) (*PairReach, error), timeout time.Duration) [][]byte {
	frames := make([][]byte, 0, len(peers))
	for _, peer := range peers {
		reachCtx, cancel := context.WithTimeout(ctx, timeout)
		answer, err := reach(reachCtx, peer.SidecarId)
		cancel()
		if errors.Is(err, ErrIslandPairingUnknown) || errors.Is(err, ErrIslandPairingRefused) {
			continue
		}
		frame := &ForwarderCommunityPairedFrame{SidecarId: peer.SidecarId}
		if err == nil && answer != nil {
			paired := BridgePairedPeerOf(peer.SidecarId, answer)
			frame.Answered, frame.Address, frame.Derivation, frame.Routes = true, paired.Address, paired.Derivation, paired.Routes
		}
		frames = append(frames, frame.Marshal())
	}
	if len(frames) == 0 {
		return [][]byte{(&ForwarderCommunityPairedFrame{}).Marshal()}
	}
	return frames
}
