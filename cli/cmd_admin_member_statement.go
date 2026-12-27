// What the server asks for before it ends a member's access, gives it back or removes other people's clients (DESIGN.md
// §7.10; sidecar's identity_member_act.go): a statement by this computer's device, for minutes and for that act alone. A
// sign-in alone does none of them. admin.members.statement signs one for a suspension, a return or the end of clients;
// admin.members.hold signs a removal's beside the log's own MemberRevoke, by one presence check, and keeps the second
// here, in memory alone, until admin.members.act files it once the server denied the member. ur and the apps call both.

package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A removal that the daemon signed and nobody filed yet.
type urMemberHold struct {
	statement []byte
	notAfter  time.Time
	// posts and keeps the MemberRevoke, or its proposal; nil where the log holds nothing of the member as far as this
	// device knows
	file func(ctx context.Context) (*sidecar.MemberRevocation, error)

	memberId sidecar.Id
	network  string
}

// The holds of a daemon, by their ids: one is filed once, and none after the server's statement ended.
type urMemberHolds struct {
	mutex sync.Mutex
	holds map[string]*urMemberHold
}

func newUrMemberHolds() *urMemberHolds {
	return &urMemberHolds{holds: map[string]*urMemberHold{}}
}

// Keeps hold for the removal of params, and answers its id.
func (self *urMemberHolds) keep(params *urMemberRevokeParams, hold *urMemberHold) string {
	id := make([]byte, 16)
	rand.Read(id)
	holdId := base64.RawURLEncoding.EncodeToString(id)
	hold.memberId, hold.network = params.MemberId, params.Network
	self.mutex.Lock()
	defer self.mutex.Unlock()
	now := time.Now()
	for otherId, other := range self.holds {
		if !now.Before(other.notAfter) {
			delete(self.holds, otherId)
		}
	}
	self.holds[holdId] = hold
	return holdId
}

// What files the removal that params names by its hold, nil where there is none to file.
func (self *urMemberHolds) take(params *urMemberRevokeParams) func(ctx context.Context) (*sidecar.MemberRevocation, error) {
	self.mutex.Lock()
	defer self.mutex.Unlock()
	hold := self.holds[params.HoldId]
	if hold == nil || hold.memberId != params.MemberId || hold.network != params.Network {
		return nil
	}
	delete(self.holds, params.HoldId)
	if !time.Now().Before(hold.notAfter) {
		return nil
	}
	return hold.file
}

// What admin.members.hold answers.
type urMemberHoldReply struct {
	// admin.members.act's.
	HoldId string `json:"hold_id"`
	// POST /network/member-remove's.
	Statement []byte `json:"statement"`
}

// The acts of admin.members.statement. A removal of a member is none of them: admin.members.hold signs it.
var urMemberActs = map[string]protocol.MemberActKind{
	"suspend":        protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND,
	"restore":        protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE,
	"remove_clients": protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS,
}

// admin.members.statement's params, the person having confirmed the act in ur or in an app.
type urMemberStatementParams struct {
	// As urMemberRevokeParams.Network.
	Network string `json:"network,omitempty"`
	// One of urMemberActs.
	Act string `json:"act"`
	// Whose access ends or comes back.
	MemberId *sidecar.Id `json:"member_id,omitempty"`
	// The clients that end.
	ClientIds []sidecar.Id `json:"client_ids,omitempty"`
}

// What admin.members.statement answers.
type urMemberStatementReply struct {
	Statement []byte `json:"statement"`
}

func urAdminMemberStatementMethod(members urAdminMembersTarget) *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name:    urMethodAdminMemberStatement,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urMemberStatementParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			kind, ok := urMemberActs[params.Act]
			if !ok {
				return nil, errors.New("a statement names what it is for: suspend, restore or remove_clients")
			}
			subject := &sidecar.MemberActSubject{Kind: kind, ClientIds: params.ClientIds}
			if params.MemberId != nil {
				subject.MemberId = *params.MemberId
			}
			statement, err := members.signMemberAct(ctx, params.Network, subject)
			if err != nil {
				return nil, err
			}
			return &urMemberStatementReply{Statement: statement}, nil
		},
	}
}

// See urAdminMembersTarget: a confirmed control call, with the daemon's presence prompt.
func (self *urDaemonNetwork) signMemberAct(ctx context.Context, network string, subject *sidecar.MemberActSubject) ([]byte, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.SignMemberAct(ctx, subject, sidecar.SidecarActConfirmed, self.presenceCheck(ctx, running))
}

// The daemon's statement for a command of ur's, for urAdminRunSigned.
func (self *urCli) signMemberStatement(params *urMemberStatementParams) urAdminSign {
	return func(ctx context.Context) ([]byte, error) {
		reply := &urMemberStatementReply{}
		if err := self.callDaemonPresence(ctx, urMethodAdminMemberStatement, params, reply); err != nil {
			return nil, fmt.Errorf("nothing changed: %w", err)
		}
		return reply.Statement, nil
	}
}
