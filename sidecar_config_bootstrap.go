//go:build !ios_extension && !sidecar_http

// The first CLI device runs §7.9's bootstrap from its config follower. A sealed draft retains the
// repo, Genesis time and exact first push until EVS activates the config repo and accepts that push,
// with the first head's files a retry cannot draw again: the network's first bridge block, its first
// socket-name key, a Team's starter, whose atom and rule ids are random, and the settings, whose authorization features are those
// of the build that sealed the push: base 1 is compiled from the sealed head, whatever an update adds. It
// keeps each statement the bootstrap signed too, the Genesis and base 1 among them: the identity key's
// double signature is hedged (§6.9; owner decision 821), so a retry that signed the same body again would
// post another Genesis and another base 1.
//
// A set-up that is held up before its base 1 lands, by a phone put away or a network that is gone, signs its first push
// again: evs takes no push signed over 10 minutes ago (EvsSettings.PushTimeBound). Only the push and the base that names it
// are new; the Genesis, the repo and the head's files stay. The base before may still be on its way to the log, so the
// push it names is kept, and taken back where that base turns out to be the log's first entry.
//
// On Community the same bootstrap makes an island's own Genesis (storage_island.go; D-EVS-73, D-TEAM-34): the log it
// reads and posts to is the island's handle.Log(), this device's own storage service in process, and never api; an
// island is never a Team, so no starter and no api limits are read.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether this build can start a network (StartNetwork).
const sidecarBootstraps = true

// The draft of an island this device begins of its own (storage_leave.go), beside sidecarFirstConfigDraftName.
const sidecarOwnIslandDraftName = "own_island_draft"

// How far the kept push's time may be from now while the log holds no start: half of what evs takes, so that a push
// signed again has the other half to land in.
const sidecarFirstPushAge = 5 * time.Minute

// The most earlier pushes a draft keeps. A push goes there sidecarFirstPushAge after its signing at the earliest, so the
// one dropped is far older than any request that could still carry its base.
const sidecarFirstPushEarlierCount = 4

// Each owner's candidate stays private to its sidecar. Its first push includes randomized sealed payload bytes.
type sidecarFirstConfigDraft struct {
	// the secret it is kept as
	name          string
	RepoId        Id
	OwnerMemberId Id
	SidecarId     Id
	TimeMillis    int64
	Team          bool              `json:",omitempty"`
	PolicyFiles   map[string][]byte `json:",omitempty"`
	// The first head's bridge/block as BootstrapNetwork drew it, kept with the push that seals it; none beside a push
	// kept before the bootstrap drew one, whose head holds no block.
	BridgeBlock []byte `json:",omitempty"`
	// The first head's socket/key as BootstrapNetwork made it, kept the same way: none beside a push kept before the
	// bootstrap made one, whose head holds no K_sock.
	SocketKey []byte `json:",omitempty"`
	// The first head's ServiceSettings, kept with the push that seals it (sealedSettings).
	ServiceSettings []byte `json:",omitempty"`
	Chain           [sha256.Size]byte
	SignedPush      []byte
	Payload         []byte
	// The last Signed the bootstrap made of each kind, by its purpose and type, kept before the bootstrap uses it, so a
	// retry that signs the same body again takes back the same bytes (sign). One of each kind: a retry draws another
	// bridge block, which replaces the last, so retries do not grow the draft.
	Signed map[string][]byte `json:",omitempty"`
	// The pushes of the same head that signAgain dropped, oldest first.
	Earlier []sidecarFirstConfigPush `json:",omitempty"`
}

// A first head's push and the header of the base that names it, none where the bootstrap was cut before it signed one.
type sidecarFirstConfigPush struct {
	Chain        [sha256.Size]byte
	SignedPush   []byte
	Payload      []byte
	SignedHeader []byte `json:",omitempty"`
}

// The key a draft keeps its Signed of a kind under.
func sidecarFirstConfigSignedName(purpose string, signedType bridge.SignedType) string {
	return fmt.Sprintf("%s/%d", purpose, signedType)
}

var sidecarFirstConfigHeaderName = sidecarFirstConfigSignedName(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER)

// Whether a push sealed the draft's head, so that a retry takes back its files.
func (self *sidecarFirstConfigDraft) sealed() bool {
	return len(self.SignedPush) != 0 || len(self.Earlier) != 0
}

// Drops the kept push where its time is too far from now, for the bootstrap to sign the same head again. Only for a log
// that was read and holds no start.
func (self *sidecarFirstConfigDraft) signAgain(now time.Time) error {
	if len(self.SignedPush) == 0 {
		return nil
	}
	statement, err := ParseEvsStatement(self.SignedPush)
	if err != nil {
		return ErrSidecarStoreFailed
	}
	if now.Sub(time.UnixMilli(statement.Push.GetTimeMs())).Abs() <= sidecarFirstPushAge {
		return nil
	}
	self.Earlier = append(self.Earlier, sidecarFirstConfigPush{Chain: self.Chain, SignedPush: self.SignedPush, Payload: self.Payload,
		SignedHeader: self.Signed[sidecarFirstConfigHeaderName]})
	self.Earlier = self.Earlier[max(0, len(self.Earlier)-sidecarFirstPushEarlierCount):]
	self.Chain, self.SignedPush, self.Payload = [sha256.Size]byte{}, nil, nil
	delete(self.Signed, sidecarFirstConfigHeaderName)
	return nil
}

// Takes back the earlier push that the log's first entry names, whose base landed after signAgain had dropped it. The
// entry isn't judged here: it picks among this device's own pushes, and the bootstrap then holds the log to that base.
func (self *sidecarFirstConfigDraft) takeNamed(first []byte) {
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(first, entry); err != nil {
		return
	}
	_, header, err := configParseBase(entry)
	if err != nil {
		return
	}
	index := slices.IndexFunc(self.Earlier, func(push sidecarFirstConfigPush) bool {
		return bytes.Equal(push.Chain[:], header.GetConfigHeadSha256())
	})
	if index < 0 {
		return
	}
	named := self.Earlier[index]
	self.Chain, self.SignedPush, self.Payload = named.Chain, named.SignedPush, named.Payload
	delete(self.Signed, sidecarFirstConfigHeaderName)
	if len(named.SignedHeader) != 0 {
		self.Signed[sidecarFirstConfigHeaderName] = named.SignedHeader
	}
}

// The identity key's Signed over body, as signedType under purpose: the one this draft kept of that kind when it signed
// the same body, or a new one kept in its place before it is answered.
func (self *sidecarFirstConfigDraft) sign(sign ConfigSignFunction, secrets SidecarSecrets, purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	name := sidecarFirstConfigSignedName(purpose, signedType)
	if kept, found := self.Signed[name]; found {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(kept, signed); err != nil || signed.GetType() != uint32(signedType) {
			return nil, ErrSidecarStoreFailed
		}
		if bytes.Equal(signed.GetBody(), body) {
			return signed, nil
		}
	}
	signed, err := sign(purpose, signedType, body)
	if err != nil {
		return nil, err
	}
	encoded, err := proto.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if self.Signed == nil {
		self.Signed = map[string][]byte{}
	}
	self.Signed[name] = encoded
	return signed, self.keep(secrets)
}

// The head the kept push sealed, from the head a retry drew: its bridge block and its K_sock, or none, and a Team's
// starter files.
func (self *sidecarFirstConfigDraft) restoreHead(head *ConfigHead) (*ConfigHead, error) {
	head, err := head.WithFile(ConfigHeadBridgeBlockPath, self.BridgeBlock)
	if err != nil {
		return nil, err
	}
	if head, err = head.WithFile(ConfigHeadSocketKeyPath, self.SocketKey); err != nil {
		return nil, err
	}
	if !self.Team {
		return head, nil
	}
	// Its randomized atom and rule ids are already in the signed push.
	return restoreFirstAclFiles(head, self.PolicyFiles)
}

// The ServiceSettings the kept push sealed, nil for a head that held none. A draft from before it kept them has them as
// the last this device signed: a build signs one body alone, so until an update signs another they are the sealed ones.
func (self *sidecarFirstConfigDraft) sealedSettings() ([]byte, error) {
	if self.ServiceSettings != nil {
		return self.ServiceSettings, nil
	}
	purpose, _ := ConfigStatementPurpose(bridge.SignedType_SIGNED_SERVICE_SETTINGS)
	kept, found := self.Signed[sidecarFirstConfigSignedName(purpose, bridge.SignedType_SIGNED_SERVICE_SETTINGS)]
	if !found {
		return nil, nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(kept, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_SERVICE_SETTINGS) {
		return nil, ErrSidecarStoreFailed
	}
	// as configSignRecord wrote it into the head
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// Puts the draft between BootstrapNetwork and args' signer and first head, whose Prepare is evs's: what an earlier run
// signed and sealed is taken back, and what this one does is kept in secrets before it is used. Every push of a draft
// seals one head, the one signAgain has signed again too, since takeNamed may take an earlier one back. starter plans a
// Team's starting policy on its first head.
func (self *sidecarFirstConfigDraft) attach(args *ConfigBootstrapArgs, secrets SidecarSecrets,
	starter func(ctx context.Context, genesis *ConfigState, head *ConfigHead) (*ConfigHead, error)) error {
	if self.sealed() {
		// before anything signs: sign keeps the last record of a kind alone
		settings, err := self.sealedSettings()
		if err != nil {
			return err
		}
		self.ServiceSettings = settings
		args.Files = maps.Clone(args.Files)
		if args.Files == nil {
			args.Files = map[string][]byte{}
		}
		if settings != nil {
			args.Files[ConfigHeadServiceSettingsPath] = settings
		}
		args.KeepAuthFeatures = true
	}
	sign, prepare := args.Sign, args.First.Prepare
	// what a retry signs again it takes back from the draft, so it posts the same Genesis and base 1
	args.Sign = func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return self.sign(sign, secrets, purpose, signedType, body)
	}
	args.First.Initialize = func(ctx context.Context, genesis *ConfigState, head *ConfigHead) (*ConfigHead, error) {
		if self.sealed() {
			return self.restoreHead(head)
		}
		// kept with the push Prepare seals it in
		block, err := head.ReadFile(ConfigHeadBridgeBlockPath)
		if err != nil {
			return nil, err
		}
		self.BridgeBlock = block
		if self.SocketKey, err = head.ReadFile(ConfigHeadSocketKeyPath); err != nil {
			return nil, err
		}
		if !self.Team {
			return head, nil
		}
		if head, err = starter(ctx, genesis, head); err != nil {
			return nil, err
		}
		self.PolicyFiles = make(map[string][]byte, len(aclSaveHeadPaths))
		for _, path := range aclSaveHeadPaths {
			if self.PolicyFiles[path], err = head.ReadFile(path); err != nil {
				return nil, err
			}
		}
		return head, nil
	}
	args.First.Prepare = func(ctx context.Context, key *EvsRepoKey, genesis *ConfigState, head *ConfigHead) (*ConfigHeadPush, error) {
		if len(self.SignedPush) != 0 {
			return &ConfigHeadPush{Head: head, Version: 1, Chain: self.Chain, SignedPush: self.SignedPush, Payload: self.Payload}, nil
		}
		settings, err := head.ReadFile(ConfigHeadServiceSettingsPath)
		if err != nil {
			return nil, err
		}
		push, err := prepare(ctx, key, genesis, head)
		if err != nil {
			return nil, err
		}
		self.ServiceSettings = settings
		self.Chain, self.SignedPush, self.Payload = push.Chain, push.SignedPush, push.Payload
		return push, self.keep(secrets)
	}
	return nil
}

// Keeps the candidate before any POST that may win the race at the API.
func (self *sidecarFirstConfigDraft) keep(secrets SidecarSecrets) error {
	record, err := json.Marshal(self)
	if err != nil {
		return err
	}
	return secrets.Put(self.name, record)
}

// Completes an existing winning draft's repo and first head even if a prior process published base 1.
// The verified winner becomes the anchor only while this selection remains in use.
func (self *SidecarConfigFollower) trustFirstOwnerGenesis(ctx context.Context, source *storageFirstUse, projection *ConfigProjection, readErr error) error {
	running := self.sidecar
	served := projection.SignedGenesis
	identity := source.identity
	networkId := identity.NetworkId
	secrets := source.secrets
	draftName := sidecarFirstConfigDraftName
	if source.keepAnchor != nil {
		draftName = sidecarOwnIslandDraftName
	}
	clearDraft := func() error { return secrets.Delete(draftName) }
	draft := &sidecarFirstConfigDraft{name: draftName}
	record, err := secrets.Get(draftName)
	switch {
	case err == nil:
		if err := json.Unmarshal(record, draft); err != nil || draft.RepoId == (Id{}) ||
			draft.SidecarId != identity.SidecarId || draft.OwnerMemberId == (Id{}) {
			return ErrSidecarStoreFailed
		}
		if len(served) > 0 {
			log, err := NewConfigLog(self.logSettings(), served)
			if err != nil || log.State().NetworkId() != networkId {
				return ErrSidecarAnchorMismatch
			}
			genesis := log.State().Genesis()
			if !bytes.Equal(genesis.GetOwnerSidecarId(), identity.SidecarId.Bytes()) || !bytes.Equal(genesis.GetConfigRepoId(), draft.RepoId.Bytes()) {
				return self.trustFirstUseGenesis(source, served, clearDraft)
			}
			if len(projection.Entries) > 0 {
				draft.takeNamed(projection.Entries[0])
			}
		}
	case errors.Is(err, ErrSidecarStoreAbsent):
		if readErr != nil {
			// A failed GET says nothing about the existence of another owner's Genesis.
			return readErr
		}
		if len(served) > 0 {
			return self.trustFirstUseGenesis(source, served, nil)
		}
		draft = nil
	default:
		return err
	}

	// The bootstrap's EVS and log writes use the same store selection.
	island, err := running.storageBootstrapIsIsland(source.handle)
	if err != nil {
		return err
	}
	logClient, err := source.handle.LogClient()
	if err != nil {
		return err
	}
	memberId, team, ownerErr := running.firstConfigOwner(island)
	if draft != nil && readErr == nil && len(served) == 0 && ownerErr == nil && (draft.OwnerMemberId != memberId || draft.Team != team) {
		// nothing of it landed, and the store would refuse it for good: the network became a Team, or stopped being one
		draft = nil
	}
	if draft != nil && readErr == nil && len(served) == 0 {
		if err := draft.signAgain(self.clock.Now()); err != nil {
			return err
		}
	}
	if draft == nil {
		if ownerErr != nil {
			return ownerErr
		}
		draft = &sidecarFirstConfigDraft{name: draftName, RepoId: NewEvsRepoId(), OwnerMemberId: memberId, Team: team,
			SidecarId: identity.SidecarId, TimeMillis: self.clock.Now().UnixMilli()}
		if err := draft.keep(secrets); err != nil {
			return err
		}
	}

	gkm := self.args.Gkm
	drafter, ok := gkm.(GkmGroupDrafter)
	if !ok {
		return ErrGkmUnavailable
	}
	var landed atomic.Pointer[ConfigState]
	evsArgs, err := running.evsClientArgs(gkm, func() GkmAuthView {
		if state := landed.Load(); state != nil {
			return state
		}
		return nil
	}, func(context.Context, bridge.SignedType, proto.Message) error {
		return errors.New("the config repo is named in Genesis")
	}, source.handle)
	if err != nil {
		return err
	}
	// its state is the bootstrap's own, which no follower moves: a pin above it is withheld at once (QD-1202)
	evsArgs.ConfigWait = nil
	evs, err := NewEvsClient(evsArgs)
	if err != nil {
		return err
	}
	defer evs.Close()
	args := &ConfigBootstrapArgs{
		NetworkId: networkId, SidecarId: identity.SidecarId, IdentityPublicKey: identity.IdentityPublicKey, Browser: identity.Browser,
		OwnerMemberId: draft.OwnerMemberId, ConfigRepoId: draft.RepoId, GenesisTime: time.UnixMilli(draft.TimeMillis),
		Sign: func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
			return running.Sign(purpose, signedType, body, nil)
		},
		TimeZone:  running.timeZoneToGive(),
		Publisher: logClient, Projection: logClient,
		// an island's first head takes the network's derived block (bridge_address_policy.go)
		Community: island,
		First: &ConfigFirstHead{
			Draft: func(ctx context.Context, genesis *ConfigState) (*EvsRepoKey, error) {
				// The tentative state serves only to draft the candidate's local config group.
				if joiner, ok := gkm.(GkmConfigJoiner); ok {
					joiner.AuthUnconfirmed(genesis, draft.RepoId)
				}
				return drafter.DraftGroup(ctx, &GkmCreateGroupArgs{NetworkId: networkId, RepoId: draft.RepoId, Kind: protocol.RepoKind_REPO_KIND_CONFIG})
			},
			Prepare: evs.PrepareConfigHead,
			Commit:  evs.CommitConfigHead,
		},
		BaseLanded: func(ctx context.Context, state *ConfigState) error {
			landed.Store(state)
			gkm.AuthAdvanced(state)
			return nil
		},
		CreateRepo: func(ctx context.Context) error {
			_, err := evs.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &draft.RepoId})
			return err
		},
	}
	if err := draft.attach(args, secrets, func(ctx context.Context, genesis *ConfigState, head *ConfigHead) (*ConfigHead, error) {
		quota, err := running.sidecarApi.Limits(ctx)
		if err != nil {
			return nil, err
		}
		plan, err := planFirstTeamAcl(ctx, genesis, head, quota, running.aclWriterSettings(), self.clock.Now())
		if err != nil {
			return nil, err
		}
		return plan.Head, nil
	}); err != nil {
		return err
	}
	result, err := BootstrapNetwork(ctx, args)
	if err != nil {
		return fmt.Errorf("the first configuration is pending: %w", err)
	}
	if source.keepAnchor != nil && !result.Won {
		// no other device writes to a store in this device's own directory
		return ErrSidecarAnchorMismatch
	}
	source.head = result.Pin
	return self.trustFirstUseGenesis(source, result.SignedGenesis, clearDraft)
}

// Who a first configuration this device signs names as the network's owner, by the credential it runs on, and whether the
// network is a Team. Only a Team credential carries a member_id. The API authenticates this same device and verifies its
// owner's membership before accepting its Genesis. An island is Community's, never a Team's (Team stays hosted): it reads
// the user's membership alone.
func (self *Sidecar) firstConfigOwner(island bool) (memberId Id, team bool, err error) {
	claims := parseSidecarJwt(self.sidecarApi.currentByJwt())
	member := claims.stringClaim("member_id")
	team = member != "" && !island
	if !team {
		member = claims.stringClaim("user_id")
	}
	memberId, err = ParseId(member)
	if err != nil || memberId == (Id{}) {
		return Id{}, false, errors.New("no owner membership is available for the first configuration")
	}
	return memberId, team, nil
}

// A retry of the exact already-sealed Team head. Empty table files are significant. A file the draft doesn't name is one
// that a policy save wrote only from a later release on, so the sealed head has none.
func restoreFirstAclFiles(head *ConfigHead, files map[string][]byte) (*ConfigHead, error) {
	if len(files[ConfigHeadPolicyPath]) == 0 {
		return nil, ErrSidecarStoreFailed
	}
	restored := map[string][]byte{}
	for _, path := range aclSaveHeadPaths {
		restored[path] = files[path]
	}
	return head.withChanges(restored)
}

// The Owner's Team creation includes the fixed starter, with the rules of each feature the first head turns on
// (AclTeamStartDocumentFor). Its request rule and grants must fit the network's effective limits, and its policy tests
// must pass before the first signature.
func planFirstTeamAcl(ctx context.Context, state *ConfigState, head *ConfigHead, quota *QuotaLimits, settings *SidecarAclWriterSettings, now time.Time) (*AclSavePlan, error) {
	features, err := aclHeadAuthFeatures(head)
	if err != nil {
		return nil, err
	}
	plan, err := PlanAclSave(ctx, &AclSaveInput{Policy: AclTeamStartDocumentFor(features), Head: head, State: state, Limits: aclWriterLimits(quota, settings), Now: now})
	if err != nil {
		return nil, err
	}
	if err := plan.Tests.Err(); err != nil {
		return nil, err
	}
	return plan, nil
}
