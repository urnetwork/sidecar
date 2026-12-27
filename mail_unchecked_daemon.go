//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a removed device had deleted and nobody can check, for a desktop app whose mail ur daemon holds (mail_unchecked.go),
// beside mail_secret_daemon.go's methods, whose admission, unlock and end it shares: the person's own app alone, and no
// agent's session.
//
//	list      one row for each removed device, with how much it had deleted and the names of the first logins. It changes
//	          nothing and asks for no unlock
//	keep      nothing is deleted, and this computer doesn't ask about it again. It takes no unlock
//	delete    all of a row for good, once the person unlocked the computer for it. The prompt names the device. A row
//	          that changed since it was shown is refused, before the prompt and after it. One that was cut off with no
//	          answer is told as neither done nor refused (mailSecretAct)

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// See the file header's list row.
func (self *mailSecretDaemon) uncheckedList(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailUncheckedParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	reviews, err := client.UncheckedDeletions(ctx)
	if err != nil {
		return nil, err
	}
	return &DaemonMailUncheckedReply{Reviews: reviews}, nil
}

// See the file header's keep and delete rows.
func (self *mailSecretDaemon) uncheckedAnswer(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailUncheckedAnswerParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.SidecarId == (Id{}) || params.Review == "" || params.Answer != MailUncheckedDelete && params.Answer != MailUncheckedKeep {
		return nil, ErrMailSecretInvalid
	}
	reply := &DaemonMailUncheckedReply{}
	answer := func(ctx context.Context) error {
		var err error
		reply.Answered, err = client.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
			SidecarId: params.SidecarId, Answer: params.Answer, Review: params.Review, Confirmed: true,
		})
		return err
	}
	act := &mailSecretAct{}
	if params.Answer == MailUncheckedKeep {
		err = answer(ctx)
	} else {
		reply.Refused, err = self.unlocked(ctx, call, &params.MemberReviewScope, func(ctx context.Context) (*PersonUnlockPrompt, error) {
			reviews, err := client.UncheckedDeletions(ctx)
			if err != nil {
				return nil, err
			}
			i := slices.IndexFunc(reviews, func(review *MailUncheckedReview) bool { return review.SidecarId == params.SidecarId })
			if i < 0 || reviews[i].Review != params.Review {
				return nil, ErrMailUncheckedChanged
			}
			device := mailSecretLine(reviews[i].Device)
			if device == "" {
				// a device without a name is told apart by the start of its id, as the apps show it
				device = params.SidecarId.String()[:8]
			}
			return &PersonUnlockPrompt{Purpose: PersonUnlockRemovedDelete, Device: device}, nil
		}, act.of(answer))
	}
	switch {
	case errors.Is(err, ErrMailUncheckedChanged) || errors.Is(act.err, ErrMailUncheckedChanged):
		return &DaemonMailUncheckedReply{Refused: PersonUnlockChanged}, nil
	case reply.Answered != nil:
		// it was done, whatever became of the app meanwhile
		reply.Refused = ""
		self.log.Infof("[mail]the person answered about what a removed device had deleted: %s, %d logins and %d messages deleted",
			params.Answer, reply.Answered.LoginCount, reply.Answered.MessageCount)
		return reply, nil
	case act.lost(reply.Refused):
		self.log.Infof("[mail]deleting what a removed device had deleted was cut off: what became of it isn't known here")
		return &DaemonMailUncheckedReply{}, nil
	case err != nil:
		return nil, err
	}
	return reply, nil
}
