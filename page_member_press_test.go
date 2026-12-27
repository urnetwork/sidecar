//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A press is answered by its own operation alone, once, and ends with a cancel or with the caller; a passkey's ceremony takes
// no press.
func TestPageMemberPress(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel := newTestPresencePageChannel(t, world)
	facts := []*ApprovalLine{{Id: "act", Name: "act", Values: []*ApprovalNoteValue{approvalContent("act", "stops it")}}}
	ask := func(ctx context.Context) (*PagePresenceStep, chan error) {
		t.Helper()
		steps, ended := make(chan *PagePresenceStep, 1), make(chan error, 1)
		go func() { ended <- channel.Press(ctx, facts, func(step *PagePresenceStep) { steps <- step }) }()
		select {
		case step := <-steps:
			if step.Ceremony == nil || step.Ceremony.Operation != PagePresencePress || len(step.Ceremony.Facts) != 1 || len(step.Ceremony.CredentialId) != 0 {
				t.Fatalf("step %+v", step)
			}
			return step, ended
		case err := <-ended:
			t.Fatalf("nobody was asked: %v", err)
			return nil, nil
		}
	}

	step, ended := ask(t.Context())
	browser := newTestPageBrowser(t)
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, PagePresenceAnswer{CredentialId: []byte{1}, ClientDataJson: []byte("{}")}); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("a passkey's answer to a press: %v", err)
	}
	if _, err := channel.PressPresence(t.Context(), NewId().String()); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("another session's press: %v", err)
	}
	if done, err := channel.PressPresence(t.Context(), step.SessionId); err != nil || !done.Done {
		t.Fatalf("the press: %+v %v", done, err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if _, err := channel.PressPresence(t.Context(), step.SessionId); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("a press twice: %v", err)
	}

	step, ended = ask(t.Context())
	if err := channel.CancelPresence(t.Context(), step.SessionId); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err == nil {
		t.Fatal("a cancel counted as a press")
	}

	ctx, cancel := context.WithCancel(t.Context())
	step, ended = ask(ctx)
	cancel()
	if err := <-ended; err == nil {
		t.Fatal("a caller who left was answered")
	}
	if _, err := channel.PressPresence(t.Context(), step.SessionId); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("a press after the caller left: %v", err)
	}

	enrollTestPageKey(t, world, channel, browser)
	steps, checked := make(chan *PagePresenceStep, 1), make(chan error, 1)
	go func() {
		_, err := channel.PresenceCheck(t.Context(), func(step *PagePresenceStep) { steps <- step })([]byte("a synthetic act"))
		checked <- err
	}()
	step = <-steps
	if _, err := channel.PressPresence(t.Context(), step.SessionId); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("a press for a passkey: %v", err)
	}
	if err := channel.CancelPresence(t.Context(), step.SessionId); err != nil {
		t.Fatal(err)
	}
	if err := <-checked; err == nil {
		t.Fatal("the passkey's act went on")
	}
}
