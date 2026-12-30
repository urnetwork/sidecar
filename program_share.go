//go:build !ios_extension && !sidecar_http

// Sharing a program (PROG-M13-15; DESIGN-COMPUTE §29.11, §29.13; R-PROG-4, R-PROG-6, R-PROG-7, D-PROG-8; QD-1511,
// QD-1514, QD-1516, QD-1517, QD-1642, QD-1675), the person's acts on their own device, never an agent's (§29.6):
//
//	review   the member's verified definition, frozen and scanned as export's review is (program_export.go): every
//	         text field passes the held credentials and the record's redaction rules, each match replaced whole by
//	         [removed] and counted. The frozen .agentx is rendered once, unsigned (QD-1642), for its SHA-256 and size,
//	         and nothing of it is kept. The sheet names the program, its agents and models, what the share holds by
//	         count, what was removed, who sees what, the link, the devices that will serve it and the warning where
//	         none of them is always on (ProgramCommunityServingDevices), with a review id, random and held until
//	         ProgramSettings.ReviewTtl. A tagged sidecar acts for no person and refuses; the team's programs.share
//	         off refuses (ErrProgramsShareOff), and a policy this device has not read refuses as unread
//	file     Share files kind 28 (NewProgramShareAction: tool program.share, its body the share's what, who and link)
//	         through the gate as the person's own act, with no run or agent; the classifier never decides it. Until a
//	         person approves it on an approval-capable device the answer is pending with the approval's id, and the
//	         review stays held for the retry that finds the approval
//	effect   approved, the frozen file is rendered again from the definition the review froze and must be the bytes
//	         the card named (its SHA-256), then written to the member's own vault as at most
//	         RecordBodySettings.SessionBlobPieceCount session_blob pieces of at most BlobByteCount, part_sha256 the
//	         file's (QD-1516), and the kind-60 version (ProgramShareBody) naming the pieces, its header's action_id
//	         the use's. The effect key is ApprovalEffectKey of the approval's id and that action id, so Lookup finds
//	         the version by its header's action_id in the vault and the writer's journal, and a retry after a crash
//	         writes no second share. A review this daemon no longer holds, or a file that renders other bytes, is
//	         not_done: the person shares again
//	list     Shares lists the member's active shares. One with a piece erased, expired or lost since is unavailable:
//	         its page and its download answer 404 (RECORD.md, section 7), so the list and the program's page say so
//	revoke   Unshare and UnshareAll write a kind-60 version naming the one it replaces with its revocation time, the
//	         person's act, with no approval since it narrows; every serving device answers 404 at its next request
//	         (PROG-M13-16's)
//	narrow   Narrow writes a version that shares the same link with the network's members alone, the person's act as
//	         revoking is. Nothing widens a share again: whoever wants it wider reviews the program again, and the
//	         approval, the version and the link are new
//
// A share is for the network's members unless the person picks any URnetwork account at the review, which
// programs.share must allow there, at Share and at the effect. The version holds what the approval named
// (ProgramShareBody.audience), and what its line reads as together is programCommunityShareLine's.
//
// A person may select projected history and an accepted editor proposal. The exact archive's digest,
// counts and masked goal bind kind 28. Only a release of that review records its disclosure.
// Rendering is bounded by the staging and piece limits.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The share review is spent, expired or was never made here: review the program again.
	ErrProgramShareReviewExpired = errors.New("share_review_expired: the share review expired or was already used")
	// The member's shares cannot be read whole, so a new share cannot rule out an earlier use of its approval.
	ErrProgramShareHistoryUnproved = errors.New("the member's shares cannot be read whole")
	// No share of the member's has that id, or none of the program is active.
	ErrProgramShareNotFound = errors.New("share not found")
	// A share the daemon cannot build or read: an id, host or action that is not one it made.
	ErrProgramShareInvalid = errors.New("program share invalid")
	// The network's programs.share is team, so a share with any URnetwork account is not made.
	ErrProgramShareMembersOnly = errors.New("share_members_only: the network lets only its members open shared programs")

	// A description for a program that has its own, or beside a piece or history, which no import's share has.
	errProgramShareDescription = fmt.Errorf("%w: only an import, shared whole, takes a description on its share; any other program has its own", ErrProgramInvalid)
)

// The words a share's audience goes by in the share methods' JSON.
const (
	// Any URnetwork account but a guest's (ProgramShareAudienceAnyone).
	ProgramShareAudienceNameAnyone = "anyone"
	// The network's members (ProgramShareAudienceTeam).
	ProgramShareAudienceNameTeam = "team"
)

// An audience's word, team for any but anyone.
func programShareAudienceName(audience uint32) string {
	if audience == ProgramShareAudienceAnyone {
		return ProgramShareAudienceNameAnyone
	}
	return ProgramShareAudienceNameTeam
}

// The audience name says, the network's members where it says none.
func programShareAudienceOf(name string) (uint32, error) {
	switch name {
	case "", ProgramShareAudienceNameTeam:
		return ProgramShareAudienceTeam, nil
	case ProgramShareAudienceNameAnyone:
		return ProgramShareAudienceAnyone, nil
	}
	return 0, ErrProgramShareAudienceUnknown
}

// The shares' settings (QD-702). The component reads its Sidecar's program and record body settings beside these.
type ProgramShareSettings struct {
	// The random bytes of a share id: QD-1514's 16, 128 bits, 26 base32 characters.
	IdByteCount int
	// The share reviews one Sidecar holds at once: 8. Zero holds none, so no share is possible.
	ReviewMaxCount int
	// How long the effect waits for the share's entries to land: 30 seconds. Past it the entries stay in the writer's
	// journal, signed, for its pump to push, and Lookup finds the version either way. Non-positive waits not at all.
	LandTimeout time.Duration
	// How often a review is made again after its network's rules, or this Sidecar's own state, moved under it, and how long
	// it waits before each: 10 times, 100 milliseconds. A device reads the rules anew at its start, so a person who opens the
	// sheet right then would read that nothing can be shared. Zero makes none again.
	ReviewAgainCount    int
	ReviewAgainInterval time.Duration
}

// The defaults, the only place one is set.
func DefaultProgramShareSettings() *ProgramShareSettings {
	return &ProgramShareSettings{
		IdByteCount:    16,
		ReviewMaxCount: 8,
		LandTimeout:    30 * time.Second,

		ReviewAgainCount:    10,
		ReviewAgainInterval: 100 * time.Millisecond,
	}
}

// What a share review asks.
type ProgramShareArgs struct {
	ProgramId Id `json:"program_id"`
	// As in export, a history choice is separate from the consent to use a model. A piece for a goal is the proposal of
	// the editor that the person accepted: no goal by itself makes one.
	History   bool     `json:"history,omitempty"`
	Proposal  string   `json:"proposal,omitempty"`
	Citations []string `json:"citations,omitempty"`
	Binary    []string `json:"binary,omitempty"`
	// Who may sign in to the graph and the file: team, the network's members, which none reads as, or anyone, any
	// URnetwork account.
	Audience string `json:"audience,omitempty"`
	// What the sharer says of an import, which has no description of its own (§43.5): the page shows it to anyone with
	// the link. Refused for any other program, whose definition has its own.
	Description string `json:"description,omitempty"`
	// ur daemon's methods set it: this device runs ur daemon, so it serves its member's shares.
	daemon bool
}

// The definition a share is made of: program, or an import with what its sharer says of it, which the scans then read as
// they read every description. The stored program keeps none.
func (self *ProgramShareArgs) described(program *Program, settings *ProgramSettings) (*Program, error) {
	if self.Description == "" {
		return program, nil
	}
	if program == nil || program.Kind != ProgramKindImport {
		return nil, errProgramShareDescription
	}
	described := *program
	described.Description = self.Description
	if err := described.Validate(settings); err != nil {
		return nil, err
	}
	return &described, nil
}

// What a share is made of, as the component reads it at review: the Sidecar's own (Sidecar.programShareSource), or a
// test's.
type ProgramShareSource struct {
	// The member's verified definition, frozen and scanned: what the share's file carries and its card shows.
	Program *Program
	// What the scans replaced with [removed], by rule.
	Removed map[string]int
	// The share host's label (ProgramShareScopedHost).
	Host string
	// <net>.<root> (ProgramShareZone).
	Zone string
	// The devices that will serve the share, and the sheet's warning.
	Serving *ProgramCommunityServing
	// Writes the frozen file: the same bytes at every call, or an error.
	Write func(ctx context.Context, output io.Writer) error
	// The Genesis of the island that Host was made on, empty for a host of the member alone (program_share_claim.go).
	StoreGenesis []byte
	archive      *programArchiveReview
}

// A device the sheet names as one that will serve the share.
type ProgramShareServingDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// The member's agents' enclave, which is always on.
	Enclave bool `json:"enclave"`
}

// The share sheet: what kind 28's card shows and what the effect writes, exactly. It carries no instruction text and no
// value a scan matched.
type ProgramShareReview struct {
	// Random; it acts on this sheet alone, until Expires.
	ReviewId  string `json:"review_id"`
	ProgramId Id     `json:"program_id"`
	// The name and description as the file carries them, after the scans: both are open to anyone with the link.
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	Agents      []ProgramExportSheetAgent `json:"agents"`
	// The selected, reviewed piece and whether this file carries history.
	History bool                  `json:"history"`
	Goal    string                `json:"goal,omitempty"`
	Binary  []ProgramExportBinary `json:"binary,omitempty"`
	// What the share holds, by category.
	Counts []*ProgramShareCount `json:"counts"`
	// By rule, the most first.
	Removed      []ProgramExportRemoved `json:"removed"`
	RemovedCount int                    `json:"removed_count"`
	// Who signs in to the graph and the file: anyone (any URnetwork account) or team (the network's members alone).
	// Anyone with the link sees the page's first part: the name, the description, the agent count, when it was shared
	// and the network's name.
	Audience string `json:"audience"`
	// The audiences the network lets a share take now, the narrowest first: team, and anyone where programs.share
	// allows it.
	Audiences []string `json:"audiences"`
	// What an account of another network reads in the file, in the card's own lines; empty where Audience is team.
	StrangerLines []string `json:"stranger_lines"`
	Link          string   `json:"link"`
	ShareId       string   `json:"share_id"`
	// The frozen file's SHA-256, lowercase hex, and its size.
	AgentxSha256    string `json:"agentx_sha256"`
	AgentxByteCount int64  `json:"agentx_byte_count"`
	// Kind 28's card, as an approver's device renders its lines.
	Lines []string `json:"lines"`
	// The devices that will serve it, enclaves first.
	Serving []ProgramShareServingDevice `json:"serving"`
	// none_always_on: the link answers only while one of them is online; none: nothing serves it yet.
	Warning ProgramCommunityServingWarning `json:"warning,omitempty"`
	// The warning lasts until a store indexer gathers the share: the store is an island.
	UntilIndexer bool      `json:"until_indexer,omitempty"`
	Expires      time.Time `json:"expires"`
}

// Share's states.
const (
	// Kind 28 waits for a person to approve it on an approval-capable device; call Share again with the review.
	ProgramShareStatePending = "pending"
	// The share's kind-60 version is written: the link answers while a serving device is online.
	ProgramShareStateShared = "shared"
)

// What Share came to.
type ProgramShareResult struct {
	// If the host cannot be proved the share is saved but not served.
	Warning ProgramCommunityServingWarning `json:"warning,omitempty"`
	State   string                         `json:"state"`
	// The approval kind 28 waits for, while pending.
	ApprovalId *Id    `json:"approval_id,omitempty"`
	ShareId    string `json:"share_id"`
	Link       string `json:"link"`
	// The kind-60 version, once shared.
	EntryId *Id `json:"entry_id,omitempty"`
}

// One of the member's active shares.
type ProgramShareView struct {
	// The original link stays in place while its host awaits verification.
	Warning   ProgramCommunityServingWarning `json:"warning,omitempty"`
	ShareId   string                         `json:"share_id"`
	ProgramId Id                             `json:"program_id"`
	// The share host's label, which a serving device registers.
	Host string `json:"host"`
	// Whom the share is for: anyone (any URnetwork account) or team (the network's members). Nothing widens it.
	Audience string `json:"audience"`
	// Whom its page signs in now: the narrower of Audience and the network's programs.share, "" while sharing is off
	// there or this device has not read it, when the page answers no one.
	AudienceNow  string    `json:"audience_now"`
	History      bool      `json:"history"`
	AgentxSha256 string    `json:"agentx_sha256"`
	AgentxSize   uint64    `json:"agentx_size"`
	Created      time.Time `json:"created"`
	// A piece of its frozen file is gone from the vault, so its page and its download answer 404.
	Unavailable bool `json:"unavailable,omitempty"`
	// Its newest version.
	EntryId Id `json:"entry_id"`
	// Empty for a share that is served, else ProgramStateOffUnchecked: what the device UncheckedDevice names wrote
	// of it was not checked, so it is served to nobody, and sharing the program again makes a new link.
	State           string `json:"state,omitempty"`
	UncheckedDevice string `json:"unchecked_device,omitempty"`
}

// What Unshare and UnshareAll revoked.
type ProgramUnshareResult struct {
	// The share ids revoked, each once; empty where each was revoked already.
	Revoked []string `json:"revoked"`
}

// What Narrow came to.
type ProgramShareNarrowResult struct {
	ShareId string `json:"share_id"`
	// Whether this call narrowed the share; false where it was the members' already.
	Narrowed bool `json:"narrowed"`
}

// What a ProgramShares runs on, which newSidecarProgramShares fills from its Sidecar and a test from fakes.
type ProgramSharesArgs struct {
	// The member's record, whose vault takes the shares, read at each use.
	Record func() (*SidecarRecord, error)
	// The gate: Sidecar.Authorize.
	Authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	// The share's source for a program.
	Source func(ctx context.Context, programId Id, daemon bool) (*ProgramShareSource, error)
	// The network's programs.share at this device's pin (Sidecar.ProgramsShare).
	Policy func() (protocol.ProgramsShareMode, error)
	// Whether this sidecar is tagged and so acts for no person; nil reads untagged.
	Tagged func() bool
	// Called once after each share made here, never after a revocation, whose link must first answer 404 from the
	// listener that serves it (§29.11); nil calls nothing.
	Made func()
	// Nil reads real time.
	Clock Clock
	// Nil takes each one's defaults.
	Settings *ProgramShareSettings
	Program  *ProgramSettings
	Actions  *ProgramActionSettings
	Body     *RecordBodySettings
}

// One review held for its Share.
type programShareHeld struct {
	source   *ProgramShareSource
	approval *ProgramShareApproval
	action   *StoredCanonicalAction
	shareId  []byte
	// the file the card names
	agentxSha256 [sha256.Size]byte
	agentxSize   int64
	sheet        *ProgramShareReview
	expires      time.Time
}

// A member's program shares, as the file header says.
type ProgramShares struct {
	// Whether our servers refuse this device's word for a host, for local
	// serving status. Synthetic sources supply their review's warning.
	refused   func(host string) bool
	record    func() (*SidecarRecord, error)
	authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	source    func(ctx context.Context, programId Id, daemon bool) (*ProgramShareSource, error)
	reviewed  func(context.Context, *ProgramShareArgs) (*ProgramShareSource, error)
	policy    func() (protocol.ProgramsShareMode, error)
	tagged    func() bool
	made      func()
	clock     Clock
	settings  ProgramShareSettings
	program   ProgramSettings
	actions   ProgramActionSettings
	body      RecordBodySettings
	// kind 28's Lookup's registration on its Sidecar, nil for none
	unregister func()

	stateLock sync.Mutex
	reviews   map[string]*programShareHeld
}

// A ProgramShares over args, refusing args missing what every use needs.
func NewProgramShares(args *ProgramSharesArgs) (*ProgramShares, error) {
	if args == nil || args.Record == nil || args.Authorize == nil || args.Source == nil || args.Policy == nil {
		return nil, fmt.Errorf("%w: shares need a record, a gate, a source and the policy", errInvalidSettings)
	}
	shares := &ProgramShares{
		record:    args.Record,
		authorize: args.Authorize,
		source:    args.Source,
		policy:    args.Policy,
		tagged:    args.Tagged,
		made:      args.Made,
		clock:     args.Clock,
		settings:  *DefaultProgramShareSettings(),
		program:   *DefaultProgramSettings(),
		actions:   *DefaultProgramActionSettings(),
		body:      *DefaultRecordBodySettings(),
		reviews:   map[string]*programShareHeld{},
	}
	if shares.tagged == nil {
		shares.tagged = func() bool { return false }
	}
	if shares.made == nil {
		shares.made = func() {}
	}
	shares.clock = clockOrReal(shares.clock)
	if args.Settings != nil {
		shares.settings = *args.Settings
	}
	if args.Program != nil {
		shares.program = *args.Program
	}
	if args.Actions != nil {
		shares.actions = *args.Actions
	}
	if args.Body != nil {
		shares.body = *args.Body
	}
	return shares, nil
}

// The component every Sidecar on a compute leg constructs, kind 28's Lookup registered with it.
const programSharesComponentName = "program-shares"

// Registers the component, its close removing kind 28's Lookup and forgetting its reviews.
func init() {
	registerComputeComponent(programSharesComponentName, newSidecarProgramShares, func(component *ProgramShares) {
		if component.unregister != nil {
			component.unregister()
		}
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		clear(component.reviews)
	})
}

// The component over sidecar's record, gate, vault and settings.
func newSidecarProgramShares(sidecar *Sidecar) (*ProgramShares, error) {
	args := &ProgramSharesArgs{
		Record:    sidecar.Record,
		Authorize: sidecar.Authorize,
		Source:    sidecar.programShareSource,
		Policy:    sidecar.ProgramsShare,
		Tagged:    func() bool { return listenersSidecarTagged(sidecar) },
		Made:      sidecar.refreshProgramShares,
	}
	if settings := sidecar.settings; settings != nil {
		args.Program = settings.Program
		args.Clock = settings.ClockOrReal()
	}
	shares, err := NewProgramShares(args)
	if err != nil {
		return nil, err
	}
	shares.reviewed = sidecar.programReviewedShareSource
	shares.refused = sidecar.programShareHostRefused
	shares.unregister = sidecar.RegisterEffectLookup(SidecarActionProgramShare, shares.Lookup)
	return shares, nil
}

// Tells this device's share server, where it runs one, that a share was made, so its host registers now and not at the
// next interval (§29.11). A phone and ur.io's page run none.
func (self *Sidecar) refreshProgramShares() {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return
	}
	for _, component := range leg.componentList() {
		if server, ok := component.(interface{ Refresh() }); ok && component.Name() == programSharesComponentName {
			server.Refresh()
		}
	}
}

// This Sidecar's program shares, or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) ProgramShares() (*ProgramShares, error) {
	return sidecarComputeComponent[ProgramShares](self, programSharesComponentName)
}

// What a share of the member's program is made of on this Sidecar: export's frozen review of the member's verified
// definition (programExportRead, reviewProgramExportDefinition), the host from the member's id, the current store and
// the device's Team scope, the zone from the network's label row, and the devices that will serve it. The file renders
// from that review through the device's archive staging, each time the same bytes.
func (self *Sidecar) programShareSource(ctx context.Context, programId Id, daemon bool) (*ProgramShareSource, error) {
	return self.programReviewedShareSource(ctx, &ProgramShareArgs{ProgramId: programId, daemon: daemon})
}

// Use the same person's export controller for the exact accepted proposal and history selection.
func (self *Sidecar) programReviewedShareSource(ctx context.Context, args *ProgramShareArgs) (*ProgramShareSource, error) {
	daemon := args.daemon
	read, err := self.programExportRead(ctx, args.ProgramId)
	if err != nil {
		return nil, err
	}
	shared, err := args.described(read.program, self.settings.Program)
	if err != nil {
		return nil, err
	}
	review, sheet, err := self.reviewProgramExportDefinition(ctx, read.scope, shared, read.created, defaultProgramExportSettings())
	if err != nil {
		return nil, err
	}
	if args.Proposal != "" || args.History || len(args.Binary)+len(args.Citations) != 0 {
		exporter, err := self.ProgramExport()
		if err != nil {
			return nil, err
		}
		choices := &ProgramExportArgs{ProgramId: args.ProgramId, Proposal: args.Proposal, History: args.History, Binary: args.Binary, Citations: args.Citations}
		if err := exporter.reviewArchive(ctx, choices, read, review, sheet); err != nil {
			return nil, err
		}
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	vault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	var settings *ProgramSettings
	if self.settings != nil {
		settings = self.settings.Program
	}
	ref := self.headCheckStoreRef()
	label, err := ProgramCommunityShareHost(vault.memberId, ref, settings)
	if err != nil {
		return nil, err
	}
	state := read.scope.state
	deviceId := read.scope.owner.identity.SidecarId
	scope, found := state.TeamScopeForDevice(deviceId)
	host, err := ProgramShareScopedHost(label, scope, found, vault.memberId)
	if err != nil {
		return nil, err
	}
	zone, err := self.programShareZone(ctx, read.scope.NetworkId())
	if err != nil {
		return nil, err
	}
	rows := []*bridge.SidecarRow{}
	for _, id := range state.SidecarIds() {
		if row := state.SidecarRow(id); row != nil {
			rows = append(rows, row)
		}
	}
	// the config's rows do not say which devices serve shares: this one, where its ur daemon or its app does
	servesHere := daemon || self.ServesProgramShares()
	servingOf := func(listening map[Id]bool) *ProgramCommunityServing {
		return ProgramCommunityServingDevices(&ProgramCommunityDevices{
			Ref: ref, MemberId: vault.memberId, Rows: rows,
			Daemon: func(sidecarId Id) bool { return servesHere && sidecarId == deviceId || listening[sidecarId] },
		})
	}
	serving := servingOf(nil)
	var storeGenesis []byte
	if ref.Mode == StorageModeIsland {
		storeGenesis = bytes.Clone(ref.GenesisSha256)
	}
	if !programShareHostProved(vault.memberId, host, storeGenesis) || self.programShareHostRefused(host) {
		serving = &ProgramCommunityServing{Warning: ProgramCommunityServingProofRequired}
	} else if serving.Warning == ProgramCommunityServingNone {
		// and any other of the member's that serves the host already, for a share made before
		serving = servingOf(self.programShareListening(ctx, host))
	}
	return &ProgramShareSource{
		Program: review.definition, archive: review.archive, Removed: sheet.removedByRule, Host: host, StoreGenesis: storeGenesis,
		Zone: zone, Serving: serving,
		Write: func(ctx context.Context, output io.Writer) error {
			return self.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
				return review.writeFrozen(ctx, review.scope, stage, output)
			})
		},
	}, nil
}

// The zone a link of networkId's stands under, by this device's label table. Only `ur daemon` keeps that table read
// (dns_label_refresh.go), so where it holds no label yet, as in a phone's app, api is asked for it once.
func (self *Sidecar) programShareZone(ctx context.Context, networkId Id) (string, error) {
	labels, err := self.NetworkLabels()
	if err != nil {
		return "", err
	}
	held := func() (string, error) {
		rows := slices.DeleteFunc(labels.Networks(), func(row NetworkLabelRow) bool { return row.NetworkId != networkId })
		if len(rows) == 0 {
			return "", ErrProgramShareNoLabel
		}
		return ProgramShareZone(rows[len(rows)-1])
	}
	zone, err := held()
	root := self.userRoot()
	if !errors.Is(err, ErrProgramShareNoLabel) || root == "" || self.sidecarApi == nil {
		return zone, err
	}
	asked, _, end := serviceCallContext(ctx, self.settings.Program.ReviewCheckTimeout, self.settings.ClockOrReal())
	defer end()
	if err := self.refreshNetworkLabel(asked, self.sidecarApi, root); err != nil {
		return "", fmt.Errorf("%w: %w", ErrProgramShareNoLabel, err)
	}
	return held()
}

// writePrivate's write for a share, which renders the same frozen definition each time the share needs its bytes: at
// review, for the SHA-256 the card names, and at the effect, which writes those bytes to the vault. The review is not
// spent, and is held to its scope and expiry as export's is.
func (self *programExportReview) writeFrozen(ctx context.Context, scope *MemberTeamScope, stage *agentxStaging, output io.Writer) error {
	if self == nil || scope != self.scope || stage == nil || output == nil || !self.current(ctx) {
		return errProgramExportUnavailable
	}
	if stage.store != nil {
		store, ok := stage.store.SidecarStore.(*sealedStore)
		if !ok || !store.scratch || store.class != agentxStagingDirectory || store.instance != scope.host.instance ||
			store.networkId == nil || *store.networkId != scope.NetworkId() {
			return errProgramExportUnavailable
		}
	}
	if _, counts, err := self.scan(ctx, self.definition); err != nil || len(counts) != 0 || !self.current(ctx) {
		return errProgramExportUnavailable
	}
	members, _, err := self.prepared(ctx)
	if err != nil {
		return err
	}
	err = stage.write(ctx, &programExportSink{ctx: ctx, review: self, private: output}, self.definition, self.created, members, &self.settings)
	if !self.current(ctx) {
		return errors.Join(errProgramExportUnavailable, err)
	}
	return err
}

// Counts and hashes a file the pieces will hold, and keeps it where keep is set. Past limit bytes it keeps and hashes
// nothing more and marks the file over, which its caller refuses once the write ends, so the archive writer's own
// refusals stay its own.
type programShareMeasure struct {
	hash      hash.Hash
	byteCount int64
	limit     int64
	over      bool
	keep      *bytes.Buffer
}

// Takes p.
func (self *programShareMeasure) Write(p []byte) (int, error) {
	if self.over || self.limit-self.byteCount < int64(len(p)) {
		self.over = true
		return len(p), nil
	}
	self.hash.Write(p)
	self.byteCount += int64(len(p))
	if self.keep != nil {
		self.keep.Write(p)
	}
	return len(p), nil
}

// The refusal of a file past the limit, nil within it.
func (self *programShareMeasure) refusal() error {
	if self.over {
		return fmt.Errorf("%w: the frozen file is larger than %d bytes, all its pieces hold", ErrProgramShareInvalid, self.limit)
	}
	return nil
}

// The most bytes a share's file may be: its pieces' total, within the archive's compressed limit.
func (self *ProgramShares) fileMaxByteCount() int64 {
	most := int64(self.body.BlobByteCount) * int64(self.body.SessionBlobPieceCount)
	return min(most, self.program.CompressedMaxByteCount)
}

// Refuses audience where programs.share, as allowed answered it, does not let a share take it.
func programShareAudienceAllowed(mode protocol.ProgramsShareMode, audience uint32) error {
	served, err := ProgramShareAudience(mode, audience)
	if err != nil {
		return err
	}
	if audience == ProgramShareAudienceAnyone && served != protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS {
		return ErrProgramShareMembersOnly
	}
	return nil
}

// The policy as Review and the effect read it: off and unread refuse.
func (self *ProgramShares) allowed() (protocol.ProgramsShareMode, error) {
	mode, err := self.policy()
	if err != nil {
		return mode, err
	}
	if ProgramsShareModeOf(mode) == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF {
		return mode, ErrProgramsShareOff
	}
	return mode, nil
}

// Reviews args' program for a share: the person's act, confirmed in the app's UI or on /dev/tty (see the file header).
// The sheet is held for its Share until it expires; nothing is written.
func (self *ProgramShares) Review(ctx context.Context, args *ProgramShareArgs, confirmed bool) (*ProgramShareReview, error) {
	for again := 0; ; again += 1 {
		review, err := self.review(ctx, args, confirmed)
		if again >= self.settings.ReviewAgainCount || !errors.Is(err, errProgramExportUnavailable) {
			return review, err
		}
		// it held nothing and showed nothing, and each reads and checks everything anew
		select {
		case <-ctx.Done():
			return nil, err
		case <-self.clock.After(self.settings.ReviewAgainInterval):
		}
	}
}

// One Review.
func (self *ProgramShares) review(ctx context.Context, args *ProgramShareArgs, confirmed bool) (*ProgramShareReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if args == nil || args.ProgramId == (Id{}) {
		return nil, fmt.Errorf("%w: no program to share", ErrProgramInvalid)
	}
	advanced := args.History || args.Proposal != "" || len(args.Citations)+len(args.Binary) != 0
	if advanced && self.reviewed == nil {
		return nil, ErrProgramExportHistoryUnavailable
	}
	if args.Description != "" && (advanced || self.reviewed == nil) {
		return nil, errProgramShareDescription
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	audience, err := programShareAudienceOf(args.Audience)
	if err != nil {
		return nil, err
	}
	mode, err := self.allowed()
	if err != nil {
		return nil, err
	}
	if err := programShareAudienceAllowed(mode, audience); err != nil {
		return nil, err
	}
	var source *ProgramShareSource
	if advanced || args.Description != "" {
		source, err = self.reviewed(ctx, args)
	} else {
		source, err = self.source(ctx, args.ProgramId, args.daemon)
	}
	if err != nil {
		return nil, err
	}
	if source == nil || source.Program == nil || source.Program.Id != args.ProgramId || source.Write == nil || advanced != (source.archive != nil) {
		return nil, fmt.Errorf("%w: no frozen definition of the program", ErrProgramShareInvalid)
	}
	manifest, err := ProgramManifestSha256(source.Program)
	if err != nil {
		return nil, err
	}
	shareId, shareIdBytes, err := NewProgramShareId(&self.settings)
	if err != nil {
		return nil, err
	}
	link := ProgramShareLink{Host: source.Host, Zone: source.Zone, ShareId: shareId}
	measure := &programShareMeasure{hash: sha256.New(), limit: self.fileMaxByteCount()}
	testHookBarrier("program.share.render.before", "")
	err = source.Write(ctx, measure)
	testHookBarrier("program.share.render.after", "")
	if err != nil {
		return nil, err
	}
	if err := measure.refusal(); err != nil {
		return nil, err
	}
	program := source.Program
	removed := 0
	for _, count := range source.Removed {
		removed += count
	}
	approval := &ProgramShareApproval{
		Format: programActionFormat, ProgramId: program.Id, Name: program.Name, ManifestSha256: ProgramSha256(manifest),
		Piece: ProgramSharePieceWhole, Description: program.Description,
		Counts: []*ProgramShareCount{
			{Category: "agents", Count: uint32(len(program.Agents))},
			{Category: "edges", Count: uint32(len(program.Edges))},
			{Category: "inputs", Count: uint32(len(program.Inputs))},
		},
		Removed: uint32(removed), Audience: audience, Link: link.String(), ShareId: shareId,
		AgentxSha256: ProgramSha256(measure.hash.Sum(nil)),
	}
	if archive := source.archive; archive != nil {
		approval.Counts, approval.Goal, approval.History = archive.counts, archive.goal, archive.history
		if archive.goal != "" {
			approval.Piece = ProgramSharePieceGoal
		}
	}
	action, err := NewProgramShareAction(approval, &self.actions)
	if err != nil {
		return nil, err
	}
	reviewId := rand.Text()
	testHookSecret("program.share.review", []byte(reviewId))
	now := self.clock.Now()
	sheet := &ProgramShareReview{
		ReviewId: reviewId, ProgramId: program.Id, Name: program.Name, Description: program.Description,
		Agents: []ProgramExportSheetAgent{}, Counts: approval.Counts, History: approval.History, Goal: approval.Goal, Removed: []ProgramExportRemoved{},
		RemovedCount: removed, Audience: programShareAudienceName(audience), Audiences: []string{ProgramShareAudienceNameTeam},
		StrangerLines: approval.StrangerLines(), Link: approval.Link, ShareId: shareId,
		AgentxSha256: approval.AgentxSha256.String(), AgentxByteCount: measure.byteCount, Lines: approval.Lines(),
		Serving: []ProgramShareServingDevice{}, Expires: now.Add(self.program.ReviewTtl),
	}
	if source.archive != nil {
		sheet.Binary = slices.Clone(source.archive.binary)
		if source.archive.expires.Before(sheet.Expires) {
			sheet.Expires = source.archive.expires
		}
	}
	if programShareAudienceAllowed(mode, ProgramShareAudienceAnyone) == nil {
		sheet.Audiences = append(sheet.Audiences, ProgramShareAudienceNameAnyone)
	}
	for _, agent := range program.Agents {
		sheet.Agents = append(sheet.Agents, ProgramExportSheetAgent{Name: agent.Spec.Name, Model: agent.Spec.Model})
	}
	for rule, count := range source.Removed {
		sheet.Removed = append(sheet.Removed, ProgramExportRemoved{Rule: rule, Count: count})
	}
	slices.SortFunc(sheet.Removed, func(a ProgramExportRemoved, b ProgramExportRemoved) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Rule, b.Rule))
	})
	if serving := source.Serving; serving != nil {
		for _, reader := range serving.Readers {
			sheet.Serving = append(sheet.Serving, ProgramShareServingDevice{
				SidecarId: reader.SidecarId, Enclave: reader.Kind == ProgramCommunityReaderEnclave,
			})
		}
		sheet.Warning, sheet.UntilIndexer = serving.Warning, serving.UntilIndexer
	} else {
		sheet.Warning = ProgramCommunityServingNone
	}
	held := &programShareHeld{
		source: source, approval: approval, action: action, shareId: shareIdBytes,
		agentxSha256: [sha256.Size]byte(approval.AgentxSha256), agentxSize: measure.byteCount, sheet: sheet,
		expires: sheet.Expires,
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, other := range self.reviews {
		if !now.Before(other.expires) {
			delete(self.reviews, id)
		}
	}
	if self.settings.ReviewMaxCount <= len(self.reviews) {
		return nil, fmt.Errorf("%w: %d share reviews are open; share or let one expire first", ErrProgramShareInvalid, len(self.reviews))
	}
	self.reviews[reviewId] = held
	return programShareSheetCopy(sheet), nil
}

// A copy the caller may change.
func programShareSheetCopy(sheet *ProgramShareReview) *ProgramShareReview {
	copied := *sheet
	copied.Agents, copied.Removed = slices.Clone(sheet.Agents), slices.Clone(sheet.Removed)
	copied.Lines, copied.Serving = slices.Clone(sheet.Lines), slices.Clone(sheet.Serving)
	copied.Binary, copied.Audiences, copied.StrangerLines = slices.Clone(sheet.Binary), slices.Clone(sheet.Audiences), slices.Clone(sheet.StrangerLines)
	copied.Counts = []*ProgramShareCount{}
	for _, count := range sheet.Counts {
		c := *count
		copied.Counts = append(copied.Counts, &c)
	}
	return &copied
}

// reviewId's held review, while it has not expired.
func (self *ProgramShares) held(reviewId string) (*programShareHeld, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reviews[reviewId]
	if held == nil || reviewId == "" {
		return nil, ErrProgramShareReviewExpired
	}
	if !self.clock.Now().Before(held.expires) {
		delete(self.reviews, reviewId)
		return nil, ErrProgramShareReviewExpired
	}
	return held, nil
}

// The held review whose action is canonical, for the effect: nil where this daemon holds none.
func (self *ProgramShares) heldFor(canonical []byte) *programShareHeld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, held := range self.reviews {
		if bytes.Equal(held.action.Bytes, canonical) {
			return held
		}
	}
	return nil
}

// Forgets reviewId's review.
func (self *ProgramShares) forget(reviewId string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.reviews, reviewId)
}

// Files reviewId's kind 28 through the gate as the person's own act on this device: pending with the approval's id
// until a person approves it on an approval-capable device, the review kept for this call again; then the effect, which
// writes the share once, and the link. A use the effect did not complete answers its error.
func (self *ProgramShares) Share(ctx context.Context, reviewId string, confirmed bool) (*ProgramShareResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	held, err := self.held(reviewId)
	if err != nil {
		return nil, err
	}
	mode, err := self.allowed()
	if err != nil {
		return nil, err
	}
	if err := programShareAudienceAllowed(mode, held.approval.Audience); err != nil {
		return nil, err
	}
	checked, err := NewProgramShareAction(held.approval, &self.actions)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(checked.Bytes, held.action.Bytes) || !proto.Equal(checked.Action, held.action.Action) {
		return nil, fmt.Errorf("%w: the action differs from the reviewed share", ErrProgramShareInvalid)
	}
	action, err := NewSidecarAction(checked, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return nil, err
	}
	// the person's own act, so the request's words are the daemon's title, never an agent's
	action.Summary = checked.Action.GetDeviceAction().GetTitle()
	action.Effect = &programShareEffect{shares: self, canonical: bytes.Clone(checked.Bytes)}
	result := &ProgramShareResult{ShareId: held.approval.ShareId, Link: held.approval.Link, Warning: held.sheet.Warning}
	if err := self.authorize(ctx, action, nil); err != nil {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			approvalId := pending.ApprovalId
			result.State, result.ApprovalId = ProgramShareStatePending, &approvalId
			return result, nil
		}
		return nil, err
	}
	outcome := action.Outcome
	if outcome == nil || outcome.State != ApprovalOutcomeDone {
		if outcome != nil && outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, fmt.Errorf("%w: the share was not written", ErrSidecarEffectNotDone)
	}
	entryId, err := IdFromBytes(outcome.EffectRef)
	if err != nil {
		return nil, err
	}
	self.forget(reviewId)
	result.State, result.EntryId = ProgramShareStateShared, &entryId
	return result, nil
}

// The share a stored kind-28 action holds, which must be exactly the action NewProgramShareAction builds from it.
func ParseProgramShareAction(canonical []byte, settings *ProgramActionSettings) (*ProgramShareApproval, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	action := stored.Action
	device := action.GetDeviceAction()
	if SidecarActionKind(action.GetKind()) != SidecarActionProgramShare || action.GetVersion() != canonicalActionVersionCompute ||
		device.GetTool() != ProgramShareTool {
		return nil, fmt.Errorf("%w: not a kind-28 share", ErrProgramShareInvalid)
	}
	share, err := ParseProgramShareBody(device.GetBody(), settings)
	if err != nil {
		return nil, err
	}
	rebuilt, err := NewProgramShareAction(share, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(rebuilt.Bytes, canonical) {
		return nil, fmt.Errorf("%w: a kind-28 action this daemon did not build from its body", ErrProgramShareInvalid)
	}
	return share, nil
}

// Kind 28's effect for one approved action, as the file header's effect row says.
type programShareEffect struct {
	shares    *ProgramShares
	canonical []byte
}

// Writes the share under the use's spend, which must be of this action, answering its kind-60 entry id.
func (self *programShareEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || !bytes.Equal(spend.Action, self.canonical) {
		return nil, fmt.Errorf("%w: the use spends another action than this share's", ErrSidecarEffectNotDone)
	}
	return self.shares.writeShare(ctx, spend.ApprovalId, spend.Action, effectKey)
}

// Writes the share for the approval approvalId names, once per effect key: the kind-60 version already written where
// its header's action_id is the use's, else the pieces and a new version.
func (self *ProgramShares) writeShare(ctx context.Context, approvalId Id, canonical []byte, effectKey []byte) ([]byte, error) {
	share, err := ParseProgramShareAction(canonical, &self.actions)
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if key := ApprovalEffectKey(approvalId, actionId); !bytes.Equal(key[:], effectKey) {
		return nil, fmt.Errorf("%w: an effect key that is not the approval's own use", ErrSidecarEffectNotDone)
	}
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	refs, err := func() ([]*RecordEntryRef, error) {
		record.programWriteLock.Lock()
		defer record.programWriteLock.Unlock()
		auth, device := record.writer.auth(), record.writer.sidecarId
		vaultId, ok := recordProgramVault(auth, device)
		if !ok {
			return nil, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
		}
		catalog, err := programShareVersions(ctx, record, vaultId)
		if err != nil {
			return nil, err
		}
		if found := catalog.find(actionId); found != nil {
			return []*RecordEntryRef{{LogId: vaultId, EntryId: found.entryId}}, nil
		}
		if !catalog.complete {
			// an earlier use cannot be ruled out: the outcome stays uncertain for recovery
			return nil, ErrProgramShareHistoryUnproved
		}
		held := self.heldFor(canonical)
		if held == nil {
			return nil, fmt.Errorf("%w: this daemon no longer holds the review that froze this share; share the program again",
				ErrSidecarEffectNotDone)
		}
		if catalog.holds(held.shareId) {
			return nil, fmt.Errorf("%w: %w: the share id is taken", ErrSidecarEffectNotDone, ErrProgramShareInvalid)
		}
		mode, err := self.allowed()
		if err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		if err := programShareAudienceAllowed(mode, share.Audience); err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		file := &bytes.Buffer{}
		measure := &programShareMeasure{hash: sha256.New(), limit: self.fileMaxByteCount(), keep: file}
		if err := held.source.Write(ctx, measure); err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		if err := measure.refusal(); err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		digest := [sha256.Size]byte(measure.hash.Sum(nil))
		if digest != held.agentxSha256 || digest != [sha256.Size]byte(share.AgentxSha256) || measure.byteCount != held.agentxSize {
			return nil, fmt.Errorf("%w: the frozen file renders other bytes than the card named; share the program again",
				ErrSidecarEffectNotDone)
		}
		if archive := held.source.archive; archive != nil && archive.history {
			checked, err := archive.read(ctx)
			if err != nil {
				return nil, errors.Join(ErrSidecarEffectNotDone, err)
			}
			if err := checked.record(ctx); err != nil {
				return nil, errors.Join(ErrSidecarEffectNotDone, err)
			}
			// The disclosure can itself advance this writer's head.
			catalog, err = programShareVersions(ctx, record, vaultId)
			if err != nil {
				return nil, err
			}
			if found := catalog.find(actionId); found != nil {
				return []*RecordEntryRef{{LogId: vaultId, EntryId: found.entryId}}, nil
			}
			if !catalog.complete || catalog.holds(held.shareId) {
				return nil, ErrProgramShareHistoryUnproved
			}
		}
		return self.writePieces(record, vaultId, catalog.head, actionId, held, file.Bytes(), digest)
	}()
	if err != nil {
		return nil, err
	}
	if refs[len(refs)-1].Seq != 0 {
		if 0 < self.settings.LandTimeout {
			// written now: the entries are signed in the journal whatever the wait comes to, so a failed wait answers done
			landCtx, cancel := context.WithTimeout(ctx, self.settings.LandTimeout)
			_ = record.Land(landCtx, refs)
			cancel()
		}
		self.made()
	}
	return refs[len(refs)-1].EntryId.Bytes(), nil
}

// Writes file as its session_blob pieces and then the kind-60 version naming them, each at the writer's head after the
// one before, so nothing else of this writer's lands between the catalog's read and the version.
func (self *ProgramShares) writePieces(record *SidecarRecord, vaultId Id, head RecordChainHead, actionId [sha256.Size]byte,
	held *programShareHeld, file []byte, digest [sha256.Size]byte) ([]*RecordEntryRef, error) {
	pieceByteCount := self.body.BlobByteCount
	if pieceByteCount <= 0 {
		return nil, fmt.Errorf("%w: pieces of %d bytes", ErrSidecarEffectNotDone, pieceByteCount)
	}
	pieces := [][]byte{}
	for start := 0; start < len(file); start += pieceByteCount {
		pieces = append(pieces, file[start:min(start+pieceByteCount, len(file))])
	}
	if len(pieces) == 0 || self.body.SessionBlobPieceCount < len(pieces) {
		return nil, fmt.Errorf("%w: a frozen file in %d pieces", ErrSidecarEffectNotDone, len(pieces))
	}
	refs := []*RecordEntryRef{}
	blobIds := [][]byte{}
	sealed := func(written []*RecordEntryRef, err error) error {
		if err != nil {
			return err
		}
		if len(written) != 1 || written[0] == nil || written[0].Spooled || written[0].LogId != vaultId {
			return ErrProgramVaultUnavailable
		}
		head = RecordChainHead{Seq: written[0].Seq, Leaf: written[0].Leaf}
		refs = append(refs, written[0])
		return nil
	}
	for index, piece := range pieces {
		err := sealed(record.writer.appendDraft(&RecordDraft{
			Kind: RecordKindSessionBlob, Source: RecordSourceApprover, NoSession: true,
			Body:        &protocol.SessionBlobBody{PartSha256: bytes.Clone(digest[:]), Index: uint32(index), Count: uint32(len(pieces))},
			BodyContent: BlobOf(piece),
		}, &head, &vaultId))
		if err != nil {
			return nil, err
		}
		blobIds = append(blobIds, refs[len(refs)-1].EntryId.Bytes())
	}
	program := held.source.Program
	body := &protocol.ProgramShareBody{
		ShareId: bytes.Clone(held.shareId), ProgramId: program.Id.Bytes(), Host: held.source.Host,
		Piece: held.approval.Piece, History: held.approval.History, AgentxSha256: bytes.Clone(digest[:]), AgentxSize: uint64(len(file)),
		BlobEntryIds: blobIds, Description: program.Description, CreatedMillis: self.clock.Now().UnixMilli(),
		Audience: held.approval.Audience, StoreGenesis: held.source.StoreGenesis,
	}
	err := sealed(record.writer.appendDraft(&RecordDraft{
		Kind: RecordKindProgramShare, Source: RecordSourceApprover, NoSession: true, Body: body, LogId: &vaultId,
		ActionId: bytes.Clone(actionId[:]),
	}, &head, &vaultId))
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// Kind 28's Lookup (§16.6's spend step 5), from the stored action, its effect key and the spend on ctx alone: done
// with the version's entry id where the vault or this writer's journal holds a kind-60 version whose header names the
// use's action_id, erased since or not; not_done where the vault's view is complete and neither holds one, or the key
// is not the approval's own use; and uncertain otherwise, a ctx with no spend included.
func (self *ProgramShares) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	actionId := ApprovalActionId(spend.ApprovalId, canonical)
	if key := ApprovalEffectKey(spend.ApprovalId, actionId); !bytes.Equal(key[:], effectKey) {
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	auth, device := record.writer.auth(), record.writer.sidecarId
	vaultId, ok := recordProgramVault(auth, device)
	if !ok {
		return nil, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
	}
	catalog, err := programShareVersions(ctx, record, vaultId)
	if err != nil {
		return nil, err
	}
	if found := catalog.find(actionId); found != nil {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: found.entryId.Bytes()}, nil
	}
	if !catalog.complete {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
}

// The member's active shares of programId, or of every program for the zero id, newest first.
func (self *ProgramShares) Shares(ctx context.Context, programId Id) ([]*ProgramShareView, error) {
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	auth, device := record.writer.auth(), record.writer.sidecarId
	vaultId, ok := recordProgramVault(auth, device)
	if !ok {
		return nil, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
	}
	catalog, err := programShareVersions(ctx, record, vaultId)
	if err != nil {
		return nil, err
	}
	member, _ := auth.Member(device)
	mode, modeErr := self.policy()
	entries := catalog.entries()
	views := []*ProgramShareView{}
	stops := catalog.stops()
	for shareId, tips := range catalog.tips() {
		head := programCommunityShareHeadOf(entries, tips)
		if head == nil {
			if len(tips) != 1 {
				// a branched line could hide a revocation: listed as no share, as it is served as none
				continue
			}
			head = &programCommunityShareHead{version: tips[0], audience: ProgramShareAudienceTeam}
		}
		body := head.version.body
		if body.GetRevokedMillis() != 0 || (programId != (Id{}) && !bytes.Equal(body.GetProgramId(), programId[:])) {
			continue
		}
		var warning ProgramCommunityServingWarning
		if self.refused != nil && (!programShareHostProved(member, body.GetHost(), body.GetStoreGenesis()) || self.refused(body.GetHost())) {
			warning = ProgramCommunityServingProofRequired
		}
		audienceNow := ""
		if served, err := ProgramShareAudience(mode, head.audience); modeErr == nil && err == nil {
			audienceNow = ProgramShareAudienceNameTeam
			if served == protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS {
				audienceNow = ProgramShareAudienceNameAnyone
			}
		}
		state, uncheckedDevice := "", ""
		if stop := stops[shareId]; stop != nil {
			warning, audienceNow, state, uncheckedDevice = "", "", ProgramStateOffUnchecked, stop.writer.String()
		}
		views = append(views, &ProgramShareView{Warning: warning, Audience: programShareAudienceName(head.audience), AudienceNow: audienceNow,
			State: state, UncheckedDevice: uncheckedDevice,
			ShareId: ProgramShareIdText(body.GetShareId()), ProgramId: recordIdOf(body.GetProgramId()), Host: body.GetHost(),
			History: body.GetHistory(), AgentxSha256: hex.EncodeToString(body.GetAgentxSha256()), AgentxSize: body.GetAgentxSize(),
			Created: time.UnixMilli(body.GetCreatedMillis()).UTC(), Unavailable: head.version.pieceGone, EntryId: head.version.entryId,
		})
	}
	slices.SortFunc(views, func(a *ProgramShareView, b *ProgramShareView) int {
		if !a.Created.Equal(b.Created) {
			return b.Created.Compare(a.Created)
		}
		return cmp.Compare(a.ShareId, b.ShareId)
	})
	return views, nil
}

// The member's active shares as a program's page reads them (ProgramListSources.Shares).
func (self *ProgramShares) listShares(ctx context.Context) ([]*ProgramListShare, error) {
	views, err := self.Shares(ctx, Id{})
	if err != nil {
		return nil, err
	}
	listed := make([]*ProgramListShare, 0, len(views))
	for _, view := range views {
		listed = append(listed, &ProgramListShare{ProgramId: view.ProgramId, ShareId: view.ShareId, Host: view.Host,
			History: view.History, Created: view.Created, Audience: view.Audience, AudienceNow: view.AudienceNow, Warning: view.Warning,
			State: view.State, UncheckedDevice: view.UncheckedDevice, Unavailable: view.Unavailable})
	}
	return listed, nil
}

// Revokes one share: the person's act, with no approval, since it narrows (see the file header).
func (self *ProgramShares) Unshare(ctx context.Context, shareId string, confirmed bool) (*ProgramUnshareResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	id, err := ParseProgramShareId(shareId, &self.settings)
	if err != nil {
		return nil, err
	}
	return self.revoke(ctx, func(body *protocol.ProgramShareBody) bool { return bytes.Equal(body.GetShareId(), id) }, true)
}

// Revokes every active share of programId: the person's act, as Unshare is.
func (self *ProgramShares) UnshareAll(ctx context.Context, programId Id, confirmed bool) (*ProgramUnshareResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if programId == (Id{}) {
		return nil, fmt.Errorf("%w: no program to unshare", ErrProgramInvalid)
	}
	return self.revoke(ctx, func(body *protocol.ProgramShareBody) bool { return bytes.Equal(body.GetProgramId(), programId[:]) }, false)
}

// Narrows one active share to the network's members: the person's act, with no approval, as Unshare is. The link stays,
// and each serving device refuses another network's account at its next request. What someone already opened or saved
// cannot be taken back. A share that is the members' already is left as it is.
func (self *ProgramShares) Narrow(ctx context.Context, shareId string, confirmed bool) (*ProgramShareNarrowResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	id, err := ParseProgramShareId(shareId, &self.settings)
	if err != nil {
		return nil, err
	}
	narrowed, err := self.rewrite(ctx, func(body *protocol.ProgramShareBody) bool {
		return body.GetRevokedMillis() == 0 && bytes.Equal(body.GetShareId(), id)
	}, true, func(body *protocol.ProgramShareBody, now int64) bool {
		if body.GetAudience() != ProgramShareAudienceAnyone {
			return false
		}
		body.Audience = ProgramShareAudienceTeam
		return true
	})
	if err != nil {
		return nil, err
	}
	return &ProgramShareNarrowResult{ShareId: ProgramShareIdText(id), Narrowed: len(narrowed) != 0}, nil
}

// Writes a revocation over every unrevoked tip of each share matches names. one: a share id, which must be one of the
// member's. A share whose line branched gets one over each tip, so no branch stays served.
func (self *ProgramShares) revoke(ctx context.Context, matches func(body *protocol.ProgramShareBody) bool, one bool) (*ProgramUnshareResult, error) {
	revoked, err := self.rewrite(ctx, matches, one, func(body *protocol.ProgramShareBody, now int64) bool {
		if body.GetRevokedMillis() != 0 {
			return false
		}
		body.RevokedMillis = now
		return true
	})
	if err != nil {
		return nil, err
	}
	return &ProgramUnshareResult{Revoked: revoked}, nil
}

// Writes a version over every tip of each share matches names, as change leaves its body, the tip's own but for what
// change sets; a tip change answers false for stays. The ids of the shares it wrote, each once. one: a share id, which
// must be one matches names.
func (self *ProgramShares) rewrite(ctx context.Context, matches func(body *protocol.ProgramShareBody) bool, one bool,
	change func(body *protocol.ProgramShareBody, now int64) bool) ([]string, error) {
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	refs, rewritten, err := func() ([]*RecordEntryRef, []string, error) {
		record.programWriteLock.Lock()
		defer record.programWriteLock.Unlock()
		auth, device := record.writer.auth(), record.writer.sidecarId
		vaultId, ok := recordProgramVault(auth, device)
		if !ok {
			return nil, nil, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
		}
		catalog, err := programShareVersions(ctx, record, vaultId)
		if err != nil {
			return nil, nil, err
		}
		rewritten := []string{}
		refs := []*RecordEntryRef{}
		found := false
		now := self.clock.Now().UnixMilli()
		tips := catalog.tips()
		keys := make([]string, 0, len(tips))
		for key := range tips {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			written := false
			for _, tip := range tips[key] {
				if !matches(tip.body) {
					continue
				}
				found = true
				body := proto.Clone(tip.body).(*protocol.ProgramShareBody)
				if !change(body, now) {
					continue
				}
				body.Replaces = tip.entryId.Bytes()
				entries, err := record.writer.appendDraft(&RecordDraft{
					Kind: RecordKindProgramShare, Source: RecordSourceApprover, NoSession: true, Body: body, LogId: &vaultId,
				}, nil, &vaultId)
				if err != nil {
					return nil, nil, err
				}
				if len(entries) != 1 || entries[0] == nil || entries[0].Spooled {
					return nil, nil, ErrProgramVaultUnavailable
				}
				refs = append(refs, entries[0])
				written = true
			}
			if written {
				rewritten = append(rewritten, ProgramShareIdText([]byte(key)))
			}
		}
		if one && !found {
			return nil, nil, ErrProgramShareNotFound
		}
		return refs, rewritten, nil
	}()
	if err != nil {
		return nil, err
	}
	if 0 < self.settings.LandTimeout && len(refs) != 0 {
		landCtx, cancel := context.WithTimeout(ctx, self.settings.LandTimeout)
		_ = record.Land(landCtx, refs)
		cancel()
	}
	return rewritten, nil
}

// One kind-60 version in the vault or the writer's journal.
type programShareVersion struct {
	entryId Id
	// nil where the version is erased or expired, or its body does not read
	body     *protocol.ProgramShareBody
	leaf     [sha256.Size]byte
	actionId []byte
	writer   Id
	// When it reached the vault, past every other for one still in the writer's journal.
	pushTimeMillis int64
	// Its writer's right was not judged: it may stop its share and never serves it (record_unchecked.go).
	unchecked bool
	// the version is in the log, so its pieces, written before it, are too
	landed bool
	// a piece of its frozen file is gone from the vault (markGonePieces)
	pieceGone bool
}

// The member's kind-60 versions, as programScheduleCatalog holds kind 59's.
type programShareCatalog struct {
	versions []*programShareVersion
	complete bool
	head     RecordChainHead
}

// The version a use wrote: the one whose signed header's action_id is the use's, erased or not. Nil for none.
func (self *programShareCatalog) find(actionId [sha256.Size]byte) *programShareVersion {
	for _, version := range self.versions {
		if bytes.Equal(version.actionId, actionId[:]) {
			return version
		}
	}
	return nil
}

// Whether any version, revoked or not, names shareId.
func (self *programShareCatalog) holds(shareId []byte) bool {
	return slices.ContainsFunc(self.versions, func(version *programShareVersion) bool {
		return version.body != nil && bytes.Equal(version.body.GetShareId(), shareId)
	})
}

// The versions whose bodies read, by entry id, as a serving device reads a share's line from them.
func (self *programShareCatalog) entries() map[Id]*programShareVersion {
	entries := map[Id]*programShareVersion{}
	for _, version := range self.versions {
		if version.body != nil && entries[version.entryId] == nil {
			entries[version.entryId] = version
		}
	}
	return entries
}

// The versions the shares' lines are read from, and those that can only stop their own share.
func (self *programShareCatalog) lines() (line []*programShareVersion, loose []*programShareVersion) {
	return recordVersionLines(self.versions, func(version *programShareVersion) recordVersionLink {
		return recordVersionLink{entryId: version.entryId, replaces: recordIdOf(version.body.GetReplaces()), unchecked: version.unchecked}
	})
}

// Each share's unreplaced versions, by share id as a string; a version whose body does not read names no share and is
// left out. A share this device holds only versions of that were not judged has those as its tips, and stops names it.
func (self *programShareCatalog) tips() map[string][]*programShareVersion {
	line, loose := self.lines()
	tips := programShareTips(line)
	for shareId, versions := range programShareTips(loose) {
		if len(tips[shareId]) == 0 {
			tips[shareId] = versions
		}
	}
	return tips
}

// The versions that no other version replaces, by share.
func programShareTips(versions []*programShareVersion) map[string][]*programShareVersion {
	replaced := map[Id]bool{}
	seen := map[Id]bool{}
	for _, version := range versions {
		if version.body != nil && len(version.body.GetReplaces()) == len(Id{}) {
			replaced[recordIdOf(version.body.GetReplaces())] = true
		}
	}
	tips := map[string][]*programShareVersion{}
	for _, version := range versions {
		if version.body == nil || len(version.body.GetShareId()) == 0 || seen[version.entryId] || replaced[version.entryId] {
			continue
		}
		seen[version.entryId] = true
		key := string(version.body.GetShareId())
		tips[key] = append(tips[key], version)
	}
	return tips
}

// The version that stops each share a version not judged stops, by share id as a string: the newest of such versions,
// unless the share's own newest came after it.
func (self *programShareCatalog) stops() map[string]*programShareVersion {
	line, loose := self.lines()
	newest := map[string]int64{}
	for _, version := range line {
		key := string(version.body.GetShareId())
		newest[key] = max(newest[key], version.pushTimeMillis)
	}
	stops := map[string]*programShareVersion{}
	for _, version := range loose {
		key := string(version.body.GetShareId())
		if held := stops[key]; len(key) != 0 && newest[key] <= version.pushTimeMillis && (held == nil || held.pushTimeMillis < version.pushTimeMillis) {
			stops[key] = version
		}
	}
	return stops
}

// The member's kind-60 versions in the vault and the writer's journal, with whether the view is complete, as
// programScheduleVersions reads kind 59's: the journal captured before the sync, so a concurrent push appears in at
// least one view, and a disputed link of the writer's chain leaving the view incomplete.
func programShareVersions(ctx context.Context, record *SidecarRecord, vaultId Id) (*programShareCatalog, error) {
	journal := &programJournal{}
	pending, err := programSharePending(record, vaultId, journal)
	if err != nil {
		return nil, err
	}
	catalog := &programShareCatalog{head: journal.head}
	err = record.Reader().syncPinned(ctx, vaultId, func(log *recordReadLog, pins *recordPins) {
		if log == nil {
			return
		}
		writer := record.writer.sidecarId
		disputed := programScheduleDisputed(log, writer, journal)
		catalog.complete = len(disputed) == 0 && programScheduleChainsComplete(log, pins, writer, journal)
		for _, entry := range log.shownWithLock() {
			if entry.Kind() != RecordKindProgramShare {
				continue
			}
			if entry.State == RecordEntryForked || entry.State == RecordEntryLost || disputed[entry.Leaf] {
				catalog.complete = false
				continue
			}
			version := &programShareVersion{
				entryId: entry.EntryId, leaf: entry.Leaf, actionId: bytes.Clone(entry.Header.Header.GetActionId()),
				writer: recordIdOf(entry.Header.Header.GetWriterSidecarId()), pushTimeMillis: entry.PushTimeMillis,
				unchecked: entry.Right != RecordEntryRightJudged,
			}
			if entry.State == RecordEntryLive && !entry.BodyInvalid && len(entry.Body) != 0 {
				body := &protocol.ProgramShareBody{}
				if proto.Unmarshal(entry.Body, body) == nil {
					version.body, version.landed = body, true
				}
			}
			catalog.versions = append(catalog.versions, version)
		}
		for _, version := range pending {
			if !disputed[version.leaf] && log.leafEntries[version.leaf] == nil {
				if log.erasedEntryIds[version.entryId] {
					version.body = nil
				}
				catalog.versions = append(catalog.versions, version)
			}
		}
		catalog.markGonePieces(log)
	})
	return catalog, err
}

// Marks each unrevoked version whose frozen file lost a piece for good, so no device can serve it whole. A piece whose
// body only waits to be fetched, or for its writer to send it, is not lost, nor is one of a version still in the
// writer's journal, whose pieces wait there with it. The caller views log.
func (self *programShareCatalog) markGonePieces(log *recordReadLog) {
	held := map[Id]bool{}
	for _, version := range self.versions {
		if version.body == nil || version.body.GetRevokedMillis() != 0 {
			continue
		}
		for _, raw := range version.body.GetBlobEntryIds() {
			held[recordIdOf(raw)] = false
		}
	}
	if len(held) == 0 {
		return
	}
	for _, entry := range log.ordered {
		if _, named := held[entry.EntryId]; !named {
			continue
		}
		switch entry.State {
		case RecordEntryLive, RecordEntryDeferred, RecordEntryWithheld:
			held[entry.EntryId] = true
		}
	}
	for _, version := range self.versions {
		if version.body == nil || version.body.GetRevokedMillis() != 0 {
			continue
		}
		version.pieceGone = slices.ContainsFunc(version.body.GetBlobEntryIds(), func(raw []byte) bool {
			id := recordIdOf(raw)
			return log.erasedEntryIds[id] || (version.landed && !held[id])
		})
	}
}

// The writer's unpushed kind-60 versions in the vault and the verified journal links to their captured head, as
// programSchedulePending reads kind 59's.
func programSharePending(record *SidecarRecord, vaultId Id, journal *programJournal) ([]*programShareVersion, error) {
	writer := record.writer
	if err := writer.load(); err != nil {
		return nil, err
	}
	pending, err := func() ([]*RecordSealedEntry, error) {
		writer.sealLock.RLock()
		defer writer.sealLock.RUnlock()
		head, err := writer.chain.Head(vaultId)
		if err != nil {
			return nil, err
		}
		journal.head = head
		return writer.chain.Pending(vaultId)
	}()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	versions := []*programShareVersion{}
	for _, sealed := range pending {
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(header.Header.GetWriterSidecarId(), writer.sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) {
			return nil, fmt.Errorf("%w: journal entry %d names another writer", ErrRecordChainCorrupt, sealed.Seq)
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgSigning, writer.identityPublicKey); err != nil {
			return nil, fmt.Errorf("%w: journal entry %d's signature", ErrRecordChainCorrupt, sealed.Seq)
		}
		journal.entries = append(journal.entries, programJournalEntry{
			head:     RecordChainHead{Seq: sealed.Seq, Leaf: sealed.Leaf},
			previous: [sha256.Size]byte(header.Header.GetPrevSha256()),
		})
		if header.Kind() != RecordKindProgramShare {
			continue
		}
		opened, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: a share journal entry's body", ErrRecordChainCorrupt)
		}
		body := &protocol.ProgramShareBody{}
		err = proto.Unmarshal(opened, body)
		clear(opened)
		if err != nil {
			return nil, fmt.Errorf("%w: a share journal entry's body", ErrRecordChainCorrupt)
		}
		versions = append(versions, &programShareVersion{
			entryId: sealed.EntryId, body: body, leaf: sealed.Leaf, actionId: bytes.Clone(header.Header.GetActionId()),
			writer: writer.sidecarId, pushTimeMillis: math.MaxInt64,
		})
	}
	return versions, nil
}
