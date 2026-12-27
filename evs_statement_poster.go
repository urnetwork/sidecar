//go:build !sidecar_http && !ios_extension

// How a device files the statements that make, delete, restore and share its repos (EvsClientArgs.FileStatement;
// §8.8, §11.12): one poster, the apps' and ur daemon's, so that neither files what the other can't. They differ in who
// asks (§16.6's control mode row):
//
//	app      every call is the person's, asked for in the app's UI: SidecarActConfirmed
//	daemon   its control socket serves agents' programs too, so a statement is filed as its call was made
//	         (withStatementCall, once the method's rule has judged the caller): a person's confirmed call as
//	         SidecarActConfirmed, and an MCP session's, a hook's or an unconfirmed one as such, for which an act signs no
//	         repo's statement (ErrSidecarActMode)
//	upkeep   what a device keeps made for its person with no call of theirs names itself (withStatementUpkeep): the
//	         member's vault, the block list its receivers read, and the network's list of listeners
//	neither  an unconfirmed call's. Work that doesn't say who asked is refused, and so is work that a call started and
//	         that goes on after its answer: a person's yes ends with the call it was given to
package sidecar

import (
	"context"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What StatementPoster files with. Every field is needed.
type StatementPosterArgs struct {
	// The follower's client, nil before it has verified the enrolled anchor, which refuses every statement.
	Config func() *ConfigClient
	// Who asks for a statement filed under ctx: DaemonStatementOrigin for a daemon.
	Origin func(ctx context.Context) SidecarActOrigin
	// The person's presence check, for a statement the log asks one of. Nil where nobody can be asked: then such a
	// statement is refused (ErrSidecarActPresence), and any other is filed.
	Presence func() SidecarPresenceCheck
}

// The poster of this device's repo statements: files each as an act of its own at the installed authority, then waits
// for the follower to observe it, before the EVS route or a later step of a creation consumes it.
func (self *Sidecar) StatementPoster(args *StatementPosterArgs) EvsFileStatementFunction {
	return func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		client := args.Config()
		if client == nil {
			return ErrEvsNoConfig
		}
		act, err := self.newAct(args.Origin(ctx))
		if err != nil {
			return err
		}
		if err := act.Add(kind, body); err != nil {
			return err
		}
		pins, err := act.Run(ctx, args.Presence())
		if err != nil {
			return err
		}
		if len(pins) == 0 {
			return ErrSidecarActState
		}
		if err := client.CatchUp(ctx); err != nil {
			return err
		}
		_, err = client.WaitFor(ctx, pins[len(pins)-1].GetVersion())
		return err
	}
}

// The context key of who asks for the statements filed under a context.
type statementAskerKey struct{}

// Who asks for the statements filed under a context, until its call has answered.
type statementAsker struct {
	origin SidecarActOrigin
	ended  atomic.Bool
}

// ctx for a call of origin's, and what ends it once the call has answered: from then on ctx, and every context made
// of it, asks as an unconfirmed call.
func withStatementCall(ctx context.Context, origin SidecarActOrigin) (context.Context, func()) {
	asker := &statementAsker{origin: origin}
	return context.WithValue(ctx, statementAskerKey{}, asker), func() { asker.ended.Store(true) }
}

// ctx for what this device keeps made for its person with no call of theirs (see the file header's upkeep row). Never
// for what a call asks for.
func withStatementUpkeep(ctx context.Context) context.Context {
	return context.WithValue(ctx, statementAskerKey{}, &statementAsker{origin: SidecarActConfirmed})
}

// Who asks for a statement a daemon files under ctx: its call, or the device's own upkeep, and else an unconfirmed
// call.
func DaemonStatementOrigin(ctx context.Context) SidecarActOrigin {
	asker, _ := ctx.Value(statementAskerKey{}).(*statementAsker)
	if asker == nil || asker.ended.Load() {
		return SidecarActUnconfirmed
	}
	return asker.origin
}
