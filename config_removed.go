// A removed device's own signed removal, taken from the refusal of its credential (§5.6; §7.10's api row; D-CORE-29).
//
// The entry that removes a device ends its client at api, and the hint of that entry races the end: a device whose
// follower loses the race reads nothing more of the log. So api's 401 to a removed client's read of the log carries one
// entry, the signed one by which the log removed the sidecar that client is bound to, and nothing else of the log. It
// stays a refusal: it opens no read, and every other request of that credential is refused as before.
//
// What it carries is a claim, as every word of api's is (I-4). The client takes it only for its own sidecar and only
// when it verifies under the keys, roles and rules of the state this device holds. The entry right after the held tip is
// then applied to the log, as a page holding it would be. One further on is not: the entries between are not this
// device's to read any more, so the log stays where it stands and the client holds the removal beside it (Removed).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A removal arrived before this client held any verified state to judge it by.
var ErrConfigRemovalNoState = errors.New("no verified config state to judge a removal by")

// api refused a removed client's read of the log and named the signed entry that removed it, which nothing verified yet.
type ConfigRemovedError struct {
	// The 401 as a caller of any route reads it.
	Refusal *SidecarApiError
	// The AuthEntry as api's log holds it.
	Entry []byte
}

// The refusal's own words.
func (self *ConfigRemovedError) Error() string {
	return self.Refusal.Error()
}

// The refusal, for a caller that asks which one it is.
func (self *ConfigRemovedError) Unwrap() error {
	return self.Refusal
}

// The refusal's JSON body. The code and the text are read as every refusal's are.
type sidecarConfigRemovedReply struct {
	Code       string `json:"code"`
	Revocation []byte `json:"revocation"`
}

// The refusal of a read of the log on route that carries a removal, nil for any other.
func configRemovedRefusal(route string, status int, body []byte) error {
	if status != http.StatusUnauthorized {
		return nil
	}
	reply := &sidecarConfigRemovedReply{}
	if err := json.Unmarshal(body, reply); err != nil || reply.Code != sidecarApiCodeSidecarRevoked || len(reply.Revocation) == 0 {
		return nil
	}
	return &ConfigRemovedError{
		Refusal: &SidecarApiError{Route: route, Status: status, Code: reply.Code},
		Entry:   reply.Revocation,
	}
}

// Whether the verified log holds sidecarId revoked, or a refusal carried its removal and it verified (TakeRemoval).
func (self *ConfigClient) Removed(sidecarId Id) bool {
	if state := self.State(); state != nil && state.SidecarRow(sidecarId).GetRevokedAt() != 0 {
		// one the network's store left keeps its place in the network
		return !configLeftMemberDevice(state.SidecarRow(sidecarId))
	}
	held := self.removed.Load()
	return held != nil && *held == sidecarId
}

// Takes the entry a refusal carried as sidecarId's removal: nil once it verified against the state this client holds,
// and the log or the client holds it; an error, with nothing changed, for one that does not verify.
func (self *ConfigClient) TakeRemoval(ctx context.Context, sidecarId Id, entryBytes []byte) error {
	self.followLock.Lock()
	defer self.followLock.Unlock()
	defer self.noteStopped()
	return self.takeRemovalWithLock(ctx, sidecarId, entryBytes)
}

// TakeRemoval, under followLock.
func (self *ConfigClient) takeRemovalWithLock(ctx context.Context, sidecarId Id, entryBytes []byte) error {
	if err := self.ctx.Err(); err != nil {
		return err
	}
	if fork := self.stop(); fork != nil {
		return fork
	}
	if self.Removed(sidecarId) {
		return nil
	}
	log := self.configLog.Load()
	if log == nil {
		return ErrConfigRemovalNoState
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
	}
	if err := log.checkRemoval(entry, sidecarId); err != nil {
		return err
	}
	if entry.GetN() == log.Pin().GetVersion()+1 {
		_, _, err := self.applyProjection(ctx, log, &ConfigProjection{Entries: [][]byte{entryBytes}})
		return err
	}
	self.removed.Store(&sidecarId)
	return nil
}

// Whether entry, one past the state this log stands at, removes sidecarId by a statement that state's keys, roles and
// rules accept. It keeps nothing and changes no state. For the goroutine that applies, as Check is.
func (self *ConfigLog) checkRemoval(entry *bridge.AuthEntry, sidecarId Id) error {
	state := self.state.Load()
	if entry.GetKind() != bridge.AuthEntryKindStatement || entry.GetN() <= state.n {
		return fmt.Errorf("%w: entry %d of kind %d is no removal past %d", ErrConfigRefused, entry.GetN(), entry.GetKind(), state.n)
	}
	statement, err := self.judgeStatementBy(state, entry, func(statement *configStatement) error {
		return self.checkHeaderPast(state, statement, state.RetentionPoint())
	})
	if err != nil {
		return err
	}
	next := newConfigStateBuilder(state, state.n+1, state.chain, entry.GetTimeMs())
	if err := configApplyStatement(next, statement, false); err != nil {
		return err
	}
	if next.finish().SidecarRow(sidecarId).GetRevokedAt() == 0 {
		return fmt.Errorf("%w: %s at %d does not remove this device", ErrConfigRefused, statement.signedType, entry.GetN())
	}
	return nil
}
