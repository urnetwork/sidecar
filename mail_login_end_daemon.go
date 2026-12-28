//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// "Done with this login" for a desktop app whose vault ur daemon holds (mail_login_end.go), beside mail_secret_daemon.go's
// methods, whose admission, unlock, limits and end it shares: the person's own app alone, and no agent's session.
//
//	review    what the end of one login will do, and its steps. It changes nothing and asks for no unlock
//	end       the whole act, once the person unlocked the computer for it. The prompt names the login and says whether
//	          its address is burned with it. A login that changed since the review is refused, before the prompt and
//	          after it. An act begun goes on to its end when the app leaves
//	state     the steps while it runs
//	trash     the logins in Trash, with no secret of theirs
//	put back  one of them. It takes no unlock, since it gives nothing away and ends nothing

package sidecar

import (
	"context"
	"errors"
)

// See the file header's review row.
func (self *mailSecretDaemon) reviewLoginEnd(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailLoginParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) {
		return nil, ErrMailSecretInvalid
	}
	review, err := client.ReviewLoginEnd(ctx, params.EntryId)
	if err != nil {
		return nil, err
	}
	return &DaemonMailLoginEndReply{Review: review}, nil
}

// See the file header's state row.
func (self *mailSecretDaemon) loginEndState(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailLoginParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) {
		return nil, ErrMailSecretInvalid
	}
	state, err := client.LoginEndState(ctx, params.EntryId)
	if err != nil {
		return nil, err
	}
	return &DaemonMailLoginEndReply{State: state}, nil
}

// See the file header's end row.
func (self *mailSecretDaemon) endLogin(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailLoginEndParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) || params.Review == "" {
		return nil, ErrMailSecretInvalid
	}
	reply := &DaemonMailLoginEndReply{}
	act := &mailSecretAct{}
	refused, err := self.unlocked(ctx, call, &params.MemberReviewScope, func(ctx context.Context) (*PersonUnlockPrompt, error) {
		review, err := client.ReviewLoginEnd(ctx, params.EntryId)
		if err != nil {
			return nil, err
		}
		if review.Review != params.Review {
			return nil, ErrMailLoginEndChanged
		}
		login, err := client.SecretLogin(ctx, params.EntryId)
		if err != nil {
			return nil, err
		}
		purpose := PersonUnlockLoginEnd
		if review.State.Burn == MailLoginEndSkipped || review.State.Burn == MailLoginEndDone {
			purpose = PersonUnlockLoginTrash
		}
		return &PersonUnlockPrompt{Purpose: purpose, Site: login.Site, Account: login.Account}, nil
	}, act.of(func(ctx context.Context) error {
		var err error
		reply.State, err = client.EndLogin(ctx, params.EntryId, &MailLoginEndArgs{Review: params.Review, Confirmed: true})
		return err
	}))
	switch {
	case errors.Is(err, ErrMailLoginEndChanged) || errors.Is(act.err, ErrMailLoginEndChanged):
		return &DaemonMailLoginEndReply{Refused: PersonUnlockChanged}, nil
	case reply.State != nil:
		// it ran, whatever became of the app meanwhile
		reply.Failed = act.err != nil
		self.log.Infof("[mail]ended a login of its person, who unlocked for it")
		return reply, nil
	case act.lost(refused):
		self.log.Infof("[mail]ending a login was cut off: what became of it isn't known here")
		return &DaemonMailLoginEndReply{}, nil
	case err != nil:
		return nil, err
	}
	return &DaemonMailLoginEndReply{Refused: refused}, nil
}

// See the file header's trash row.
func (self *mailSecretDaemon) loginTrash(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailLoginTrashParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	logins, err := client.TrashedVaultEntries(ctx)
	if err != nil {
		return nil, err
	}
	return &DaemonMailLoginTrashReply{Logins: logins}, nil
}

// See the file header's put back row.
func (self *mailSecretDaemon) putBackLogin(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailLoginParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) {
		return nil, ErrMailSecretInvalid
	}
	if err := client.PutBackVaultEntry(ctx, params.EntryId); err != nil {
		return nil, err
	}
	return &DaemonMailLoginTrashReply{}, nil
}
