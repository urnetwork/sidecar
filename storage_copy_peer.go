//go:build !sidecar_http && !ios_extension

// What a network's own devices say to each other about its full copies and about a copy that takes the lost holder's place
// (STORAGE_COPY, §11.13; owner decision 1593). The holder is no part of it: the questions go over the devices' verified
// sessions, so they are answered while the network's storage is away.
//
//	state      how far the asked device's copy is and which repos it holds. To an Owner's consented device alone
//	take_over  the asked device's copy is to take the lost holder's place, with the signed designation that says so. From an
//	           Owner's consented device alone, and the asked one checks it by itself (storage_take_over.go): first whether it
//	           could, and once the lost one is signed out, for good
//	part       whether the asked device's storage took a lost holder's place, and the id under which the others bring what the
//	           copy lacks; where the asked device has the network's storage, and whether its holder answers it
//	           (storage_take_where.go). To every standing device of the network's members
//	brought    the asking device brought its part, or what of it it couldn't bring yet
//	signed     an Owner's consented device signed what came short as all there is (signStorageLoss)
//
// Each side reads who the other is from its own verified state. A body carries ids and digests, never a name or a path.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What is asked (storageCopyAsk.Ask).
const (
	storageCopyAskState    = "state"
	storageCopyAskTakeOver = "take_over"
	storageCopyAskPart     = "part"
	storageCopyAskBrought  = "brought"
	storageCopyAskSigned   = "signed"
)

// How many devices an open page asks at a time.
const storageCopyAskCount = 4

// One question.
type storageCopyAsk struct {
	Ask      string          `json:"ask"`
	TakeOver *storageTakeAsk `json:"take_over,omitempty"`
	// part: ask the holder too, whether it answers you
	Holder bool `json:"holder,omitempty"`
	// brought and signed: which taking over it was. brought: the repos, 16 bytes each, whose history there ends before what the
	// asking device has read of it, and those of which it holds more than it could bring yet: with any of these it hasn't
	// brought its part. signed: the repos whose shorter history is signed as all there is, or is another member's to sign
	TakeOverId   *Id    `json:"take_over_id,omitempty"`
	LowerRepoIds []byte `json:"lower_repo_ids,omitempty"`
	HeldRepoIds  []byte `json:"held_repo_ids,omitempty"`
}

// What a device says of its copy, or to a question about a taking over.
type storageCopyAnswer struct {
	// a StorageCopy* state
	State string `json:"state"`
	// it could keep one: a disk of its own that no app's sleep ends
	Keeps         bool  `json:"keeps,omitempty"`
	DoneByteCount int64 `json:"done_byte_count,omitempty"`
	ByteCount     int64 `json:"byte_count,omitempty"`
	RepoCount     int64 `json:"repo_count,omitempty"`
	// the repos it holds whole, 16 bytes each, sorted. Not ReposNamed: more than an answer names
	RepoIds    []byte `json:"repo_ids,omitempty"`
	ReposNamed bool   `json:"repos_named,omitempty"`
	// when the holder's storage was as the copy is, when it was last checked whole, and when the last pass ended
	CurrentAtMs int64 `json:"current_at_ms,omitempty"`
	CheckedAtMs int64 `json:"checked_at_ms,omitempty"`
	PassedAtMs  int64 `json:"passed_at_ms,omitempty"`
	// how many objects the holder's disk didn't give at the last pass, and what they are, as far as an answer names them
	HolderUnreadCount int64             `json:"holder_unread_count,omitempty"`
	HolderUnread      []*StorageLeftOut `json:"holder_unread,omitempty"`
	// how far this device itself read the network's log and the config repo's pushes, which it has beside the copy
	LogVersion    uint64 `json:"log_version,omitempty"`
	ConfigVersion uint64 `json:"config_version,omitempty"`
	// the log it is of, where that ends in it, and the digest of all it holds
	TipVersion    uint64 `json:"tip_version,omitempty"`
	GenesisSha256 []byte `json:"genesis_sha256,omitempty"`
	ContentSha256 []byte `json:"content_sha256,omitempty"`
	// a taking over on that device, of the log GenesisSha256: its id, whether it found no other one beside it
	// (storage_take_alone.go), whether the log names that device, whether the storage is in use there, and whether every device
	// brought its part, with the repos that some device read further than they go there
	TakeOverId *Id `json:"take_over_id,omitempty"`
	// it could take the storage over, once the lost holder is signed out
	TakeOverReady    bool   `json:"take_over_ready,omitempty"`
	TakeOverAlone    bool   `json:"take_over_alone,omitempty"`
	TakeOverSwitched bool   `json:"take_over_switched,omitempty"`
	TakeOverOpen     bool   `json:"take_over_open,omitempty"`
	AllBrought       bool   `json:"all_brought,omitempty"`
	LowerRepoIds     []byte `json:"lower_repo_ids,omitempty"`
	// the repos of which some device holds more than it could bring yet
	HeldRepoIds []byte `json:"held_repo_ids,omitempty"`
	// part: which device has the network's storage as the asked one uses it, the one that it goes over to, and whether the first
	// of them answered it just now
	StoreHolderId *Id  `json:"store_holder_id,omitempty"`
	TakenById     *Id  `json:"taken_by_id,omitempty"`
	HolderAnswers bool `json:"holder_answers,omitempty"`
	// why the asked act was not done: a StorageRefusal* code and its words, "" for done
	RefusalCode    string `json:"refusal_code,omitempty"`
	RefusalMessage string `json:"refusal_message,omitempty"`
}

// Whether the copy is on its way out.
func (self *storageCopyAnswer) leaves() bool {
	return self != nil && self.State == StorageCopyLeaving
}

// The refusal it carries, nil for none.
func (self *storageCopyAnswer) refusal() error {
	if self.RefusalCode == "" {
		return nil
	}
	return &StorageRefusalError{Code: self.RefusalCode, Message: self.RefusalMessage}
}

// Serves the questions on this generation's verified peers until it ends.
func (self *Sidecar) attachStorageCopies(env *SidecarEnv) error {
	if env.Subprotocol == nil {
		return nil
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_STORAGE_COPY, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		if request == nil || request.Peer == nil || request.Peer.Restricted || request.Peer.Admission == nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
		}
		ask := &storageCopyAsk{}
		if json.Unmarshal(request.Body, ask) != nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
		}
		answer, err := self.answerStorageCopy(ctx, request.Peer.SidecarId, ask)
		if err != nil {
			return nil, err
		}
		return json.Marshal(answer)
	}, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Answers what peerId, whose key its session proved, asks this device.
func (self *Sidecar) answerStorageCopy(ctx context.Context, peerId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
	denied := &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	now := self.clock.Now()
	row, standing := state.standingSidecar(peerId, max(state.timeMs, now.UnixMilli()))
	if !standing || !configRowMemberDevice(row) || configRowPaired(row) || state.Suspended(peerId) {
		return nil, denied
	}
	owner := state.OwnersConsentedDevice(peerId, now)
	part := func() *storageCopyAnswer {
		answer := self.takePartAnswer()
		if !owner {
			// which repos came short is for the one who signs it: another member may not know that they are there
			answer.LowerRepoIds, answer.HeldRepoIds = nil, nil
		}
		return answer
	}
	switch ask.Ask {
	case storageCopyAskState:
		if !owner {
			return nil, denied
		}
		record, err := self.storageCopiesRecord()
		if err != nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
		}
		return self.ownStorageCopyAnswer(record), nil
	case storageCopyAskTakeOver:
		if !owner || ask.TakeOver == nil {
			return nil, denied
		}
		err := self.takeStorageOver(ctx, peerId, ask.TakeOver)
		var refusal *StorageRefusalError
		switch {
		case errors.As(err, &refusal):
			return &storageCopyAnswer{RefusalCode: refusal.Code, RefusalMessage: refusal.Message}, nil
		case err != nil:
			self.log.Infof("[storage]the full copy could not be asked to take the storage over: %s", err)
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
		case !ask.TakeOver.HolderEnded:
			takeOverId := ask.TakeOver.TakeOverId
			return &storageCopyAnswer{TakeOverId: &takeOverId, TakeOverReady: true}, nil
		}
		return self.takePartAnswer(), nil
	case storageCopyAskPart:
		answer := part()
		answer.HolderAnswers = ask.Holder && self.storageHolderAnswers(ctx, self.storageCopies().settings.HolderAskTime/2)
		return answer, nil
	case storageCopyAskBrought, storageCopyAskSigned:
		for _, repoIds := range [][]byte{ask.LowerRepoIds, ask.HeldRepoIds} {
			if ask.TakeOverId == nil || len(repoIds)%len(Id{}) != 0 || storageCopyNamedRepoMaxCount*len(Id{}) < len(repoIds) {
				return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
			}
		}
		note := self.noteStorageBrought
		if ask.Ask == storageCopyAskSigned {
			if !owner {
				return nil, denied
			}
			note = self.noteStorageSigned
		}
		if err := note(peerId, ask); err != nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
		}
		return part(), nil
	}
	return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
}

// What this device says of its own copy now.
func (self *Sidecar) ownStorageCopyAnswer(record *storageCopiesRecord) *storageCopyAnswer {
	copies := self.storageCopies()
	copies.stateLock.Lock()
	own := copies.own
	copies.stateLock.Unlock()
	answer := &storageCopyAnswer{State: StorageCopyNone, Keeps: self.keepsStorageCopies()}
	switch {
	case own != nil:
		copied := *own
		answer = &copied
	case record.Own != nil:
		// named, and not read since this start
		answer.State = StorageCopyAsked
	}
	if left := self.storageLeftNow(); left != nil && self.storageLeftIsMore(left, own) {
		copied := *left
		answer = &copied
	}
	if follower := self.ConfigFollower(); answer.State != StorageCopyNone && follower != nil && follower.Client() != nil {
		state := follower.Client().State()
		answer.LogVersion = state.Pin().GetVersion()
		if pushes, err := self.storageConfigPushes(state); err == nil {
			answer.ConfigVersion = uint64(len(pushes))
		}
	}
	return answer
}

// Asks sidecarId, one of the network's devices, over its verified session. A refusal it answers is the answer's.
func (self *Sidecar) askStorageCopy(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
	copies := self.storageCopies()
	timeout := copies.settings.AskTimeout
	if ask.Ask == storageCopyAskTakeOver {
		// it reads its copy's whole log, and asks others
		timeout = max(timeout, copies.settings.TakeAnswerTime)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if identity := self.currentIdentity(); identity != nil && identity.SidecarId == sidecarId {
		return self.answerStorageCopy(ctx, sidecarId, ask)
	}
	if copies.ask != nil {
		return copies.ask(ctx, sidecarId, ask)
	}
	dispatcher := self.runningSubprotocol()
	if dispatcher == nil {
		return nil, ErrListenersAskUnavailable
	}
	clientId, err := self.listenersHostClient(ctx, dispatcher, sidecarId)
	if err != nil {
		return nil, err
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil {
		return nil, err
	}
	if peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != sidecarId {
		return nil, errListenersAskPeer
	}
	body, err := json.Marshal(ask)
	if err != nil {
		return nil, err
	}
	raw, err := dispatcher.Call(ctx, clientId, protocol.MessageType_STORAGE_COPY, body, &CallOptions{Timeout: timeout})
	if err != nil {
		return nil, err
	}
	after, ok := dispatcher.PeerIdentity(clientId)
	if !ok || !samePeerIdentity(peer, after) {
		return nil, errListenersAskPeer
	}
	answer := &storageCopyAnswer{}
	if json.Unmarshal(raw, answer) != nil {
		return nil, fmt.Errorf("%w: a device's answer about its full copy", ErrEvsReplyInvalid)
	}
	return answer, nil
}

// Has the devices asked how their copies are, those designated soon again and the others now and then, one round at a time,
// and keeps what they say. The status changes at its end, which an open page hears.
func (self *Sidecar) askStorageCopies(state *ConfigState, designated []Id) {
	copies, identity, now := self.storageCopies(), self.currentIdentity(), self.clock.Now()
	if identity == nil || self.ctx == nil || self.ctx.Err() != nil {
		return
	}
	copies.stateLock.Lock()
	asks, asksOthers := copies.settings.AskInterval <= now.Sub(copies.askedAt), copies.settings.AskOtherInterval <= now.Sub(copies.askedOtherAt)
	if copies.asking || copies.closed || !asks && !asksOthers {
		copies.stateLock.Unlock()
		return
	}
	copies.asking, copies.askedAt = true, now
	if asksOthers {
		copies.askedOtherAt = now
	}
	copies.stateLock.Unlock()
	sidecarIds := slices.DeleteFunc(state.SidecarIds(), func(sidecarId Id) bool {
		return sidecarId == identity.SidecarId || !state.OwnersConsentedDevice(sidecarId, now) ||
			!asksOthers && !slices.Contains(designated, sidecarId)
	})
	go func() {
		defer func() {
			copies.stateLock.Lock()
			copies.asking = false
			copies.stateLock.Unlock()
		}()
		self.runStorageCopyAsks(self.ctx, sidecarIds)
	}()
}

// Asks each of sidecarIds, a few at a time, and keeps the answers of those that gave one.
func (self *Sidecar) runStorageCopyAsks(ctx context.Context, sidecarIds []Id) {
	answers, answersLock, group := map[Id]*storageCopyAnswer{}, sync.Mutex{}, sync.WaitGroup{}
	turns := make(chan struct{}, storageCopyAskCount)
	for _, sidecarId := range sidecarIds {
		group.Add(1)
		go func() {
			defer group.Done()
			turns <- struct{}{}
			defer func() { <-turns }()
			answer, err := self.askStorageCopy(ctx, sidecarId, &storageCopyAsk{Ask: storageCopyAskState})
			if err != nil {
				// it is away, or knows no such question: what it said before stands with its time
				return
			}
			answersLock.Lock()
			defer answersLock.Unlock()
			answers[sidecarId] = answer
		}()
	}
	group.Wait()
	if len(answers) == 0 || ctx.Err() != nil {
		return
	}
	if err := self.keepStorageCopyAnswers(answers); err != nil {
		self.log.Warningf("[storage]what the devices say of their full copies was not kept: %s", err)
		return
	}
	self.StorageChanged()
}

// Keeps answers as heard now. What a device that left the network said goes with it.
func (self *Sidecar) keepStorageCopyAnswers(answers map[Id]*storageCopyAnswer) error {
	atMs, state := self.clock.Now().UnixMilli(), (*ConfigState)(nil)
	if verified, err := self.verifiedConfigState(); err == nil {
		state = verified
	}
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		for sidecarId, answer := range answers {
			record.Heard[sidecarId.String()] = &storageCopyHeard{AtMs: atMs, Answer: answer}
		}
		for key := range record.Heard {
			sidecarId, err := ParseId(key)
			if err != nil || state != nil && !state.OwnersConsentedDevice(sidecarId, time.UnixMilli(atMs)) {
				delete(record.Heard, key)
			}
		}
		return nil
	})
}
