//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// ur daemon asks for the computer's unlock before it deletes what a removed device had deleted, its prompt naming the
// device, and for none to keep it. No harness, hook or agent asks or answers, and a row that changed is refused.
func TestMailUncheckedDaemonDeletesAfterAnUnlock(t *testing.T) {
	world := newTestMailSecretWorld(t)
	session := make(chan struct{})
	sidecarId := evsTestId("the old phone")
	world.vault.unchecked = []*MailUncheckedReview{{SidecarId: sidecarId, Device: "old-phone", LoginCount: 2, MessageCount: 4, Review: "what the person was shown"}}
	list := &DaemonMailUncheckedParams{MemberReviewScope: world.scope}
	params := func(answer MailUncheckedAnswer, review string) *DaemonMailUncheckedAnswerParams {
		return &DaemonMailUncheckedAnswerParams{MemberReviewScope: world.scope, SidecarId: sidecarId, Review: review, Answer: answer}
	}
	for name, edit := range map[string]func(call *DaemonCall){
		"a harness's process": func(call *DaemonCall) { call.Hello.PeerPid = 200 },
		"an agent":            func(call *DaemonCall) { call.Hello.Agent = "agent" },
		"a hook":              func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook },
		"an unconfirmed call": func(call *DaemonCall) { call.Confirmed = false },
	} {
		for _, answers := range []chan testMailSecretAnswer{
			world.call(DaemonMethodMailUnchecked, session, list, edit),
			world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedDelete, "what the person was shown"), edit),
			world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedKeep, "what the person was shown"), edit),
		} {
			if answer := <-answers; !errors.Is(answer.err, ErrMailSecretPersonOnly) {
				t.Errorf("%s was answered: %v", name, answer.err)
			}
		}
	}
	if answer := <-world.call(DaemonMethodMailUncheckedAnswer, session, params("", "what the person was shown"), nil); !errors.Is(answer.err, ErrMailSecretInvalid) {
		t.Errorf("no answer at all: %v", answer.err)
	}
	if answer := <-world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedDelete, "another"), nil); answer.err != nil ||
		answer.result.(*DaemonMailUncheckedReply).Refused != PersonUnlockChanged {
		t.Fatalf("a row that changed: %+v, %v", answer.result, answer.err)
	}
	world.untouched("a refused answer")
	if len(world.vault.answered) != 0 {
		t.Fatalf("a refused answer reached the vault: %+v", world.vault.answered)
	}
	if answer := <-world.call(DaemonMethodMailUnchecked, session, list, nil); answer.err != nil || len(answer.result.(*DaemonMailUncheckedReply).Reviews) != 1 {
		t.Fatalf("the list: %+v, %v", answer.result, answer.err)
	}

	answers := world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedDelete, "what the person was shown"), nil)
	shown := world.prompt()
	if words := shown.Words(); words != `delete for good all the saved logins and the mail that the removed device "old-phone" had deleted` {
		t.Errorf("the prompt says %q", words)
	}
	shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	if answer := <-answers; answer.err != nil || answer.result.(*DaemonMailUncheckedReply).Refused != PersonUnlockDeclined || len(world.vault.answered) != 0 {
		t.Fatalf("a declined unlock: %+v, %v", answer.result, answer.err)
	}
	answers = world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedDelete, "what the person was shown"), nil)
	world.prompt().answer <- nil
	want := MailUncheckedAnswerArgs{SidecarId: sidecarId, Answer: MailUncheckedDelete, Review: "what the person was shown", Confirmed: true}
	answer := <-answers
	reply, _ := answer.result.(*DaemonMailUncheckedReply)
	if answer.err != nil || reply == nil || reply.Refused != "" || reply.Answered == nil || reply.Answered.MessageLeftCount != 1 ||
		len(world.vault.answered) != 1 || world.vault.answered[0] != want {
		t.Fatalf("the deletion: %+v, %v, asked %+v", reply, answer.err, world.vault.answered)
	}

	want.Answer = MailUncheckedKeep
	if answer := <-world.call(DaemonMethodMailUncheckedAnswer, session, params(MailUncheckedKeep, "what the person was shown"), nil); answer.err != nil ||
		answer.result.(*DaemonMailUncheckedReply).Answered == nil || len(world.vault.answered) != 2 || world.vault.answered[1] != want {
		t.Fatalf("keeping them: %+v, %v", answer.result, answer.err)
	}
	world.untouched("keeping them")
}

// A deletion, or a login's end, that was cut off after it began is told as neither done nor refused, since a receiver that
// does it may have gone on. One that found something else than the person was shown did nothing, and one that answered
// was done, whatever became of the app meanwhile.
func TestMailSecretDaemonDoesNotRefuseWhatItBegan(t *testing.T) {
	failed := errors.New("a failure of its own")
	for name, test := range map[string]struct {
		locks   bool
		err     error
		changed bool
		done    bool
		refused PersonUnlockReason
	}{
		"locked with no answer":          {locks: true, err: context.Canceled},
		"locked with a failure":          {locks: true, err: failed},
		"locked where something changed": {locks: true, changed: true, refused: PersonUnlockChanged},
		"locked once it was done":        {locks: true, done: true},
		"no answer in time":              {err: context.DeadlineExceeded},
		"a failure":                      {err: failed},
	} {
		for _, deletes := range []bool{true, false} {
			world := newTestMailSecretWorld(t)
			sidecarId := evsTestId("the old phone")
			world.vault.unchecked = []*MailUncheckedReview{{SidecarId: sidecarId, Device: "old-phone", LoginCount: 2, Review: "what the person was shown"}}
			world.vault.loginEnd = &MailLoginEndReview{Review: "what the person was shown"}
			world.vault.acting = func() error {
				if test.locks {
					world.instance.Lock()
				}
				switch {
				case test.changed && deletes:
					return ErrMailUncheckedChanged
				case test.changed:
					return ErrMailLoginEndChanged
				}
				return test.err
			}
			method, params := DaemonMethodMailUncheckedAnswer, any(&DaemonMailUncheckedAnswerParams{
				MemberReviewScope: world.scope, SidecarId: sidecarId, Review: "what the person was shown", Answer: MailUncheckedDelete,
			})
			if !deletes {
				method, params = DaemonMethodMailLoginEnd, &DaemonMailLoginEndParams{
					MemberReviewScope: world.scope, EntryId: world.vault.login.EntryId, Review: "what the person was shown",
				}
			}
			answers := world.call(method, make(chan struct{}), params, nil)
			world.prompt().answer <- nil
			answer := <-answers
			if test.err == failed && !test.locks {
				if !errors.Is(answer.err, failed) {
					t.Errorf("%s, %s: %+v, %v", method, name, answer.result, answer.err)
				}
				continue
			}
			var refused PersonUnlockReason
			done := false
			switch reply := answer.result.(type) {
			case *DaemonMailUncheckedReply:
				refused, done = reply.Refused, reply.Answered != nil
			case *DaemonMailLoginEndReply:
				refused, done = reply.Refused, reply.State != nil && !reply.Failed
			}
			if answer.err != nil || answer.result == nil || refused != test.refused || done != test.done {
				t.Errorf("%s, %s: %+v, %v", method, name, answer.result, answer.err)
			}
		}
	}
}
