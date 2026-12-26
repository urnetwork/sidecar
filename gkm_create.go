// KF1 forms a repo while it is keying. The creator persists its chosen group ID and RK_1 before sending its
// signed GroupForm and first GenRotate. On a retry it uses the same signed bytes, then stages the first reader,
// delegation and recovery deliveries. EVS can activate the repo after CreateGroup succeeds (D-KEYS-18).
//
// For a first config repo, DraftGroup supplies the group ID and RK_1 before base 1 so the first config head
// can be sealed. Its commitment depends on the key, repo and generation. Once base 1 lands, CreateGroup uses
// its verified S(1) pin to sign GenRotate_1. A collision on the config group's drafted ID keeps the draft,
// since the published head already commits to that key (QD-824).
//
// A creator may be away between its draft and gkm's answer, its device switched off, and gkm takes no gen/1 more than
// 10 minutes off its clock. A signed draft older than RotateDraftMaxAge is signed again, form and gen/1, over its own
// group ID and RK_1. Where an earlier try's form or gen/1 stands at gkm, the 409 brings it, and the creation goes on
// from it once it verifies as this device's own for the drafted group and key.
//
// KeyDelivery clients use the same formation flow for member devices and authorized agents (owner 610).
// The optional draft MLS engine adds the creator's leaf and epoch-0 material to the stored request.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose a GroupForm is signed under (QD-527), as gkmservice verifies it.
const gkmGroupFormPurpose = "group-form"

var (
	// Another device formed the repo's group first: this creation's draft is discarded, and the device joins the group
	// that stands by its Welcome.
	ErrGkmGroupFormed = errors.New("gkm: another device formed the repo's group")
	// gkm answered 409 for the config group's drafted id, another repo's or another device's form: no other id is drawn,
	// since the network's first config head is sealed under this one and base 1 names it (QD-824). The draft stays.
	ErrGkmDraftTaken = errors.New("gkm: the config group's drafted id is taken")
)

// What drafts KF1 before its network's base 1 (QD-824): GkmGroupClient, and a host's key client over one.
type GkmGroupDrafter interface {
	DraftGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error)
}

var _ GkmGroupDrafter = (*GkmGroupClient)(nil)

// KF1's draft as the keychain holds it: the group drawn, RK_1 and the request, byte for byte. A bootstrap draft holds
// no request until CreateGroup signs it at a state past base 1.
type gkmCreateDraft struct {
	groupId Id
	repoKey []byte
	request []byte
}

// KF1's bootstrap draft of the config repo's group (the file header; QD-824): its id and RK_1, drawn before base 1 and
// kept as KF1's draft before this answers, so a kill draws nothing new. Answers RK_1 as the key the network's first
// config head is sealed under, its generation pin {group_id, 1, C_1}; it carries no gen/1 statement yet, so cause
// REQUEST, as gen/1's will be, and no auth pin or time. A draft already kept answers its own id and RK_1, a group that
// stands its generation 1 as held. Before base 1 there is only the genesis. Only the config repo can be drafted,
// in a process that holds the network's state. The verified state determines who can sign its form.
func (self *GkmGroupClient) DraftGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	if args == nil || args.RepoId == (Id{}) || args.Kind != protocol.RepoKind_REPO_KIND_CONFIG {
		return nil, fmt.Errorf("%w: only the config repo's group is drafted before its network's base 1", ErrGkmMalformed)
	}
	if !self.holdsState() {
		return nil, fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	manager := self.manager(args.RepoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	if _, err := self.repoPins(args.RepoId); err == nil {
		// formed already: generation 1 as this device holds it
		first, err := self.heldGeneration(args.RepoId, 1)
		if err != nil {
			return nil, err
		}
		if first.key == nil {
			return nil, fmt.Errorf("%w: generation 1 is held without its key", ErrGkmKeyMissing)
		}
		return first.key, nil
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return nil, err
	}
	record, err := manager.pendingRecord()
	if err != nil {
		return nil, err
	}
	if record.create == nil {
		groupId := Id{}
		// never fails: a broken system generator crashes the program instead
		rand.Read(groupId[:])
		record.create = &gkmCreateDraft{groupId: groupId, repoKey: gkmNewRepoKey()}
		// kept before the key is answered, so nothing is sealed under an id a kill would lose
		if err := manager.putPendingRecord(record); err != nil {
			return nil, err
		}
	}
	return newGkmDraftedFirstKey(args.RepoId, record.create.groupId, record.create.repoKey)
}

// RK_1 of a bootstrap draft before its gen/1 statement exists: the generation pin and every key RK_1 derives, ref's
// included. Cause REQUEST, as KF1's gen/1 states; an empty auth pin and no time, which gen/1 states once signed.
func newGkmDraftedFirstKey(repoId Id, groupId Id, repoKey []byte) (*EvsRepoKey, error) {
	if len(repoKey) != gkmRepoKeyByteCount {
		return nil, fmt.Errorf("%w: a drafted key of %d bytes", ErrGkmMalformed, len(repoKey))
	}
	held := bytes.Clone(repoKey)
	testHookSecret("RK_g", held)
	return &EvsRepoKey{
		repoId:       repoId,
		groupId:      groupId,
		generation:   1,
		commitment:   gkmCommitment(repoId, 1, held),
		cause:        GkmCauseRequest,
		auth:         &bridge.AuthPin{},
		repoKey:      held,
		firstRepoKey: held,
	}, nil
}

// KF1: the repo's group, epoch 0 and generation 1 at gkm, then generation 1's deliveries while the repo is still
// keying, resuming after a crash. Returns RK_1, whose GroupId names the group.
func (self *GkmGroupClient) CreateGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	if args == nil || args.RepoId == (Id{}) || args.Kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED {
		return nil, fmt.Errorf("%w: a group needs its repo and kind", ErrGkmMalformed)
	}
	manager := self.manager(args.RepoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	return manager.createInFlow(ctx, args)
}

// CreateGroup with the group's flow held.
func (self *gkmGroupManager) createInFlow(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	client := self.client
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	repo := state.Repo(self.repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: repo %s: its RepoCreate has not reached this state", ErrGkmNoRepo, self.repoId)
	}
	if args.Inbox != protocol.RepoInbox_REPO_INBOX_NONE && (repo.GetInbox() != args.Inbox || !aclRepoInboxFits(repo.GetKind(), repo.GetInbox())) {
		// a mail inbox's marker or the Team inbox's (DESIGN-COMPUTE §20.4), as the verified RepoCreate carries it
		return nil, fmt.Errorf("%w: repo %s does not carry the expected inbox role", ErrGkmMalformed, self.repoId)
	}
	if args.FormedByAny {
		if key, err := self.formedElsewhereInFlow(ctx, state); key != nil || err != nil {
			return key, err
		}
	}
	for drawCount := 0; drawCount < max(1, client.settings.CreateGroupDrawCount); drawCount += 1 {
		// the group stands: only its deliveries may be missing
		if pins, err := client.repoPins(self.repoId); err == nil {
			first, err := client.heldGeneration(self.repoId, 1)
			if err != nil {
				return nil, err
			}
			if lost, err := self.dropLostCreate(first); err != nil {
				return nil, err
			} else if lost {
				return nil, fmt.Errorf("%w: repo %s", ErrGkmGroupFormed, self.repoId)
			}
			return self.finishCreate(ctx, state, pins.groupId, first)
		} else if !errors.Is(err, ErrGkmKeyMissing) {
			return nil, err
		}
		record, err := self.pendingRecord()
		if err != nil {
			return nil, err
		}
		draft := record.create
		if draft == nil || len(draft.request) == 0 {
			// a bootstrap draft's id and RK_1 are its own (DraftGroup); any other creation draws them here
			draft, err = self.draftCreate(ctx, state, args, draft)
			if err != nil {
				return nil, err
			}
			record.create = draft
			// persisted before the POST, so a kill resumes with the same bytes
			if err := self.putPendingRecord(record); err != nil {
				return nil, err
			}
		} else if configRowEnclave(state.SidecarRow(client.args.SidecarId)) {
			return nil, fmt.Errorf("%w: an agents' enclave cannot submit a signed creation draft", ErrGkmNotWriter)
		} else if stale, err := self.createDraftStale(draft); err != nil {
			return nil, err
		} else if stale {
			draft, err = self.draftCreate(ctx, state, args, &gkmCreateDraft{groupId: draft.groupId, repoKey: draft.repoKey})
			if err != nil {
				return nil, err
			}
			record.create = draft
			if err := self.putPendingRecord(record); err != nil {
				return nil, err
			}
		}
		taken, err := self.postCreate(ctx, state, record)
		if err != nil {
			return nil, err
		}
		// what stands at gkm, an earlier try's form or gen/1 included
		draft = record.create
		if taken && args.Kind == protocol.RepoKind_REPO_KIND_CONFIG {
			// the config group's id seals the first config head base 1 names (QD-824): never drawn again
			return nil, fmt.Errorf("%w: repo %s", ErrGkmDraftTaken, self.repoId)
		}
		if taken {
			// the id is another repo's, or another device formed this repo's group first: this draft goes, its MLS
			// state with it, and either another id is drawn or the device stops
			if err := self.dropCreate(record); err != nil {
				return nil, err
			}
			signed, err := client.serviceForm(ctx, self.repoId, Id{})
			if err != nil {
				return nil, err
			}
			if signed != nil {
				return nil, fmt.Errorf("%w: repo %s", ErrGkmGroupFormed, self.repoId)
			}
			continue
		}
		// the group stands at gkm: generation 1 and the pins go to the keychain
		request := &protocol.GkmGroupCreateRequest{}
		if err := proto.Unmarshal(draft.request, request); err != nil {
			return nil, fmt.Errorf("%w: a creation draft's request", ErrGkmMalformed)
		}
		signedBytes, err := gkmSignedBytes(request.GetGenRotate())
		if err != nil {
			return nil, err
		}
		generation, err := gkmStoredGeneration(signedBytes)
		if err != nil {
			return nil, err
		}
		key, err := OpenEvsRepoKey(generation, draft.repoKey)
		if err != nil {
			return nil, err
		}
		first := &gkmHeldGeneration{generation: generation, key: key}
		if err := client.putHeldGeneration(self.repoId, first); err != nil {
			return nil, err
		}
		var group MlsGroup
		var headerBytes []byte
		if client.args.Mls != nil {
			group, err = client.loadGroup(draft.groupId)
			if err != nil {
				return nil, err
			}
			headerBytes, err = proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GkmCommitHeader{Generation: 1, Auth: generation.Rotate.GetAuth()})
			if err != nil {
				return nil, err
			}
		}
		err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
			pins.groupId = draft.groupId
			if group != nil {
				pins.epoch = group.Epoch()
				pins.epochAuthenticator = group.EpochAuthenticator()
				pins.epochHeader = headerBytes
			}
			pins.generation = 1
			pins.commitment = bytes.Clone(generation.Rotate.GetCommitment())
		})
		if err != nil {
			return nil, err
		}
		return self.finishCreate(ctx, state, draft.groupId, first)
	}
	return nil, fmt.Errorf("%w: every group id drawn was taken", ErrGkmWait)
}

// Drops this device's draft of the repo's group where first, the generation 1 it took since, is another device's group's,
// whose deliveries are its former's alone while the repo is keying. False where it holds no such draft.
func (self *gkmGroupManager) dropLostCreate(first *gkmHeldGeneration) (bool, error) {
	record, err := self.pendingRecord()
	if err != nil || record.create == nil || bytes.Equal(record.create.groupId.Bytes(), first.generation.Rotate.GetGroupId()) {
		return false, err
	}
	return true, self.dropCreate(record)
}

// Drops the record's draft of a creation, its MLS state with it.
func (self *gkmGroupManager) dropCreate(record *gkmPendingRecord) error {
	draft := record.create
	record.create = nil
	if err := self.putPendingRecord(record); err != nil {
		return err
	}
	if forgetter, ok := self.client.args.Mls.(MlsGroupForgetter); ok {
		if err := forgetter.ForgetGroup(draft.groupId); err != nil && !errors.Is(err, ErrMlsGroupUnknown) {
			return err
		}
	}
	return nil
}

// Whether a creation of the repo's group that this device signed has yet to stage generation 1's deliveries.
func (self *gkmGroupManager) createUnfinished() (bool, error) {
	record, err := self.pendingRecord()
	return err == nil && record.create != nil && 0 < len(record.create.request), err
}

// The newest key this device holds of a group that stands with no creation of its own left to finish: its own, long
// formed, or another device's, whose deliveries are its former's alone while the repo is keying. Nil where gkm holds no
// form yet or this device's own draft is unfinished, and ErrGkmGroupFormed where another's group stands and this device
// holds no key of it.
func (self *gkmGroupManager) formedElsewhereInFlow(ctx context.Context, state GkmAuthView) (*EvsRepoKey, error) {
	record, err := self.pendingRecord()
	if err != nil || record.create != nil {
		return nil, err
	}
	if key, err := self.heldRepoKey(0); !errors.Is(err, ErrGkmKeyMissing) {
		return key, err
	}
	signed, err := self.client.serviceForm(ctx, self.repoId, Id{})
	if IsGkmStatus(err, http.StatusNotFound) {
		// gkm answers a read by the 404 it cached for 5 s (§11.8's resolve row), here of a sync that came between the
		// RepoCreate and the placement this creation follows. The group's POST reads the placement anew, and is told of
		// another's group by a 409
		return nil, nil
	}
	if err != nil || signed == nil {
		return nil, err
	}
	taken := self.takeGenerationsInFlow(ctx, state)
	key, err := self.heldRepoKey(0)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, fmt.Errorf("%w, whose key this device does not hold: repo %s: %w", ErrGkmGroupFormed, self.repoId, errors.Join(taken, err))
	}
	return key, err
}

// Step 2: the group's id, its MLS state, RK_1 and the whole POST /gkm/groups request. drawn is a bootstrap draft whose
// id and RK_1 stand (DraftGroup), nil to draw both here. A bootstrap draft's MLS group a kill left made is taken as it
// stands at epoch 0, since an engine makes no second group under one id.
func (self *gkmGroupManager) draftCreate(ctx context.Context, state GkmAuthView, args *GkmCreateGroupArgs, drawn *gkmCreateDraft) (*gkmCreateDraft, error) {
	client := self.client
	if err := GkmFormSignerAllowed(state, self.repoId, client.args.SidecarId); err != nil {
		return nil, err
	}
	groupId := Id{}
	if drawn != nil {
		groupId = drawn.groupId
	} else {
		// never fails: a broken system generator crashes the program instead
		rand.Read(groupId[:])
	}
	urGroup := &MlsUrGroup{NetworkId: args.NetworkId, RepoId: args.RepoId, Kind: args.Kind, OwnerMemberId: args.OwnerMemberId}
	var group MlsGroup
	if client.args.Mls != nil && drawn != nil {
		loaded, err := client.args.Mls.LoadGroup(groupId)
		switch {
		case err == nil && loaded.Epoch() != 0:
			return nil, fmt.Errorf("%w: the drafted group stands here past epoch 0", ErrGkmMalformed)
		case err == nil:
			group = loaded
		case !errors.Is(err, ErrMlsGroupUnknown):
			return nil, err
		}
	}
	if client.args.Mls != nil && group == nil {
		created, err := client.args.Mls.CreateGroup(groupId, urGroup)
		if err != nil {
			return nil, err
		}
		group = created
	}
	now := client.clock.Now()
	holders, err := KeyHolders(state, self.repoId, now)
	if err != nil {
		return nil, err
	}
	var roster []MlsMember
	if group != nil {
		roster = group.Roster()
	}
	targets, err := self.deliverySet(ctx, state, holders, now, roster, false)
	if err != nil {
		return nil, err
	}
	generationArgs := &GkmGenerationArgs{Cause: GkmCauseRequest, Auth: state.Pin(), Time: now, HoldersSha256: holders.Sha256(), WrapCount: uint32(len(targets))}
	if gkmRepoTakesDeposits(state.Repo(self.repoId)) {
		generationArgs.DropNotAfter = now.Add(client.settings.DropKeyLifetime)
	}
	var key *EvsRepoKey
	var rotate *protocol.GenRotate
	if drawn != nil {
		// over the drawn RK_1, held to the same floor: a state at position 0 signs no generation
		key, rotate, err = newGkmFirstGenerationOver(self.repoId, groupId, drawn.repoKey, generationArgs)
	} else {
		key, rotate, err = NewGkmFirstGeneration(self.repoId, groupId, generationArgs)
	}
	if err != nil {
		return nil, err
	}
	signedRotate, err := SignGenRotate(rotate, client.args.Sign)
	if err != nil {
		return nil, err
	}
	// the form carries the state its signer's right is judged at (QD-643), the one gen/1's holders are counted at
	formBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GroupForm{RepoId: self.repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1, Auth: state.Pin()})
	if err != nil {
		return nil, err
	}
	signedForm, err := gkmSign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, formBody, client.args.Sign)
	if err != nil {
		return nil, err
	}
	create := &protocol.GkmGroupCreateRequest{Form: signedForm, GenRotate: signedRotate}
	if group != nil {
		kek, err := MlsKek(group, self.repoId)
		if err != nil {
			return nil, err
		}
		genWrap, err := SealGkmGenWrap(key, groupId, group.Epoch(), kek)
		clear(kek)
		if err != nil {
			return nil, err
		}
		groupInfo, err := group.GroupInfo()
		if err != nil {
			return nil, err
		}
		sealedGroupInfo, err := SealGkmGroupInfo(key, groupId, group.Epoch(), groupInfo)
		if err != nil {
			return nil, err
		}
		create.GenWrap, create.SealedGroupInfo, create.CipherSuite = genWrap, sealedGroupInfo, uint32(mlsCipherSuiteXWing)
	}
	request, err := proto.MarshalOptions{Deterministic: true}.Marshal(create)
	if err != nil {
		return nil, err
	}
	return &gkmCreateDraft{groupId: groupId, repoKey: bytes.Clone(key.repoKey), request: request}, nil
}

// Whether a signed draft's gen/1 has a time further from now than RotateDraftMaxAge, which gkm's claim check refuses or
// soon would; the clock may also have been set back since. The draft MLS engine's epoch 0 holds gen/1's pin, so its
// draft is sent as it is.
func (self *gkmGroupManager) createDraftStale(draft *gkmCreateDraft) (bool, error) {
	client := self.client
	if !client.KeyDeliveryOnly() {
		return false, nil
	}
	request, rotate := &protocol.GkmGroupCreateRequest{}, &protocol.GenRotate{}
	if proto.Unmarshal(draft.request, request) != nil || proto.Unmarshal(request.GetGenRotate().GetBody(), rotate) != nil {
		return false, fmt.Errorf("%w: a creation draft's request", ErrGkmMalformed)
	}
	return client.settings.RotateDraftMaxAge < client.clock.Now().Sub(time.UnixMilli(rotate.GetTimeMs())).Abs(), nil
}

// The draft over what a 409's winner shows of an earlier try of this creation: this device's own form of the drafted
// group, or its gen/1 over the drafted RK_1, the creation's last write, which formed says. Nil for any other winner,
// another device's among them, and for the draft MLS engine, whose epoch 0 goes with its own form and gen/1.
func (self *gkmGroupManager) earlierCreate(state GkmAuthView, draft *gkmCreateDraft, winner []byte) (earlier *gkmCreateDraft, formed bool, err error) {
	client := self.client
	signed, request := &bridge.Signed{}, &protocol.GkmGroupCreateRequest{}
	if !client.KeyDeliveryOnly() || len(winner) == 0 || proto.Unmarshal(winner, signed) != nil ||
		!bytes.Equal(signed.GetSignerId(), client.args.SidecarId.Bytes()) {
		return nil, false, nil
	}
	if err := proto.Unmarshal(draft.request, request); err != nil {
		return nil, false, fmt.Errorf("%w: a creation draft's request", ErrGkmMalformed)
	}
	switch signed.GetType() {
	case uint32(bridge.SignedType_SIGNED_GROUP_FORM):
		form, err := gkmParseGroupForm(state, self.repoId, signed)
		if err != nil || form.groupId != draft.groupId || form.previousGroupId != (Id{}) || form.generation != 1 {
			return nil, false, nil
		}
		request.Form = signed
	case uint32(bridge.SignedType_SIGNED_GEN_ROTATE):
		generation, err := ParseGenRotate(winner, draft.groupId, 1, GkmIdentityKeys(state))
		if err != nil || !bytes.Equal(generation.Rotate.GetRepoId(), self.repoId.Bytes()) {
			return nil, false, nil
		}
		if _, err := OpenEvsRepoKey(generation, draft.repoKey); err != nil {
			return nil, false, nil
		}
		request.GenRotate = signed
		formed = true
	default:
		return nil, false, nil
	}
	requestBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, false, err
	}
	return &gkmCreateDraft{groupId: draft.groupId, repoKey: draft.repoKey, request: requestBytes}, formed, nil
}

// Step 3: POST /gkm/groups with the bytes of the record's draft, sent again while its answer is lost or gkm sheds it,
// and once over an earlier try's form, which the record then holds, as it holds an earlier try's gen/1. taken says that
// the owner marker holds another repo, or that another device's group stands.
func (self *gkmGroupManager) postCreate(ctx context.Context, state GkmAuthView, record *gkmPendingRecord) (taken bool, err error) {
	client := self.client
	request := &protocol.GkmGroupCreateRequest{}
	readRequest := func() error {
		if err := proto.Unmarshal(record.create.request, request); err != nil {
			return fmt.Errorf("%w: a creation draft's request", ErrGkmMalformed)
		}
		if client.KeyDeliveryOnly() {
			// An interrupted older draft can still file its original signed form and generation.
			request.GenWrap, request.SealedGroupInfo, request.CipherSuite = nil, nil, 0
		}
		return nil
	}
	if err := readRequest(); err != nil {
		return false, err
	}
	formTaken := false
	for sendCount, shedCount := 0, 0; sendCount < max(1, client.settings.CommitSendCount); {
		err := client.args.Api.CreateGroup(ctx, self.repoId, request)
		gkmError, refused := GkmErrorOf(err)
		switch {
		case err == nil:
			return false, nil
		case refused && gkmError.Status == http.StatusConflict:
			earlier, formed, err := self.earlierCreate(state, record.create, gkmError.Winner)
			if err != nil {
				return false, err
			}
			if earlier == nil || !formed && formTaken {
				return true, nil
			}
			// kept before it is sent, or its key is, so a kill goes on from what stands
			record.create = earlier
			if err := self.putPendingRecord(record); err != nil {
				return false, err
			}
			if formed {
				return false, nil
			}
			formTaken = true
			if err := readRequest(); err != nil {
				return false, err
			}
			continue
		case refused && gkmError.Status == http.StatusTooManyRequests && shedCount+1 < client.settings.ShedSendCount:
			shedCount += 1
			if err := client.waitShed(ctx, gkmError); err != nil {
				return false, err
			}
			continue
		case refused:
			return false, err
		case ctx.Err() != nil:
			return false, err
		case errors.Is(err, errGkmNoServiceToken):
			// no token could be had, after the call rode out api's gate lag and retried what may change (QD-1230):
			// nothing reached gkm, and the same bytes would meet the same refusal
			return false, err
		}
		// unknown: every write of the request is an If-None-Match create that equal bytes resume, so it goes again
		sendCount += 1
	}
	return false, gkmUnanswered("the group's creation")
}

// Step 4, and a resumed creation's end: generation 1's deliveries staged, the draft gone, RK_1 answered.
func (self *gkmGroupManager) finishCreate(ctx context.Context, state GkmAuthView, groupId Id, first *gkmHeldGeneration) (*EvsRepoKey, error) {
	client := self.client
	if first.key == nil {
		return nil, fmt.Errorf("%w: generation 1 is held without its key", ErrGkmKeyMissing)
	}
	if top, err := client.newestHeldGeneration(self.repoId); err == nil && 1 < top.generation.Rotate.GetGeneration() {
		// long past its creation: generation 1's deliveries stood before any later generation was claimed
		return first.key, nil
	}
	rotate := first.generation.Rotate
	// the set gen/1 counted: at its own state and time, or, where the log moved past what it retains while the creator
	// was away, this state's holders whose rows stood by then, a later one's first wrap being a late delivery
	at := time.UnixMilli(rotate.GetTimeMs())
	draftState, err := state.At(rotate.GetAuth())
	retained := !errors.Is(err, ErrGkmAuthNotRetained)
	if !retained {
		draftState, at, err = state, client.clock.Now(), nil
	}
	if err != nil {
		return nil, err
	}
	holders, err := KeyHolders(draftState, self.repoId, at)
	if err != nil {
		return nil, err
	}
	if !retained {
		staged := gkmStagedByRows(state, rotate.GetAuth().GetVersion())
		holders = slices.DeleteFunc(holders, func(holder GkmHolder) bool { return !staged(holder) })
	}
	var roster []MlsMember
	if group, err := client.loadGroup(groupId); err == nil {
		roster = group.Roster()
	}
	// Gen/1 is claimed before its wraps are staged. A restarted creator preserves the signed generation and
	// its reader deliveries, but must seal recovery wraps to bindings still effective when it finishes.
	changed := client.KeyDeliveryOnly() && draftState.Pin().GetVersion() != state.Pin().GetVersion()
	if changed {
		holders = slices.DeleteFunc(holders, func(holder GkmHolder) bool { return holder.Kind == GkmHolderRecovery })
	}
	targets, err := self.deliverySet(ctx, draftState, holders, at, roster, false)
	if err != nil {
		return nil, err
	}
	if changed {
		now := client.clock.Now()
		current, err := KeyHolders(state, self.repoId, now)
		if err != nil {
			return nil, err
		}
		recovery := slices.DeleteFunc(current, func(holder GkmHolder) bool { return holder.Kind != GkmHolderRecovery })
		wraps, err := self.deliverySet(ctx, state, recovery, now, nil, false)
		if err != nil {
			return nil, err
		}
		targets = append(targets, wraps...)
	}
	if err := self.stageDeliveries(ctx, state, groupId, first.key, targets); err != nil {
		return nil, err
	}
	record, err := self.pendingRecord()
	if err != nil {
		return nil, err
	}
	if record.create != nil {
		record.create = nil
		if err := self.putPendingRecord(record); err != nil {
			return nil, err
		}
	}
	return first.key, nil
}
