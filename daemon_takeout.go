//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for a takeout (takeout.go), as `ur takeout` and a desktop app's page send them. The daemon makes the
// copy, so it goes on after the command ends or the page is closed; daemon_takeout_wire.go has the wire.
//
//	who     the person alone, for all of them: what is counted and where the copy is are theirs too. The table refuses an
//	        agent's shell and a program (daemon_method_rules.go), and what changes something takes the person's app or
//	        terminal besides (daemonCallFromApp)
//	start   and go_on ask this computer for the person's unlock, each time, before anything is written. The prompt names the
//	        network and the folder, and says where saved logins are among it. While a hosted network's keys are lost nobody
//	        can tell its sessions from the person's programs, so nothing is copied, as no login is shown then
//	word    a computer that has no unlock to ask for takes the word that the person typed (owner decision 1500), and then
//	        gives no logins, also not to a copy that began with them. The unlock is asked for first at each call, so a word
//	        never stands in for one that the computer has
//
// A refusal is an answer: the standing beside it is what a page goes on showing.

package sidecar

import (
	"context"
	"errors"
	"strings"
)

// The takeout's methods on daemon.
func DaemonTakeoutMethods(daemon *Daemon) []*DaemonMethod {
	jobs := daemonStorageJobsOf(daemon)
	method := func(name string, confirm bool, act func(ctx context.Context, call *DaemonCall, takeout *Takeout, reply *DaemonTakeoutReply) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if confirm && !daemonCallFromApp(call) {
				return nil, ErrDaemonMethodPersonOnly
			}
			if call.Sidecar == nil {
				return nil, ErrSidecarNoIdentity
			}
			takeout := call.Sidecar.Takeout()
			if takeout == nil {
				return &DaemonTakeoutReply{Refusal: TakeoutProblemUnavailable}, nil
			}
			if daemon.PersonUnlock() == nil {
				takeout.setAsksWord(true)
			}
			reply := &DaemonTakeoutReply{}
			err := act(ctx, call, takeout, reply)
			refused := (*TakeoutError)(nil)
			if err != nil && !errors.As(err, &refused) {
				return nil, err
			}
			reply.Refusal = TakeoutProblemOf(err)
			unlock := (*PersonUnlockRefusal)(nil)
			if errors.As(err, &unlock) {
				reply.UnlockReason = unlock.Reason
			}
			standing, err := takeout.Standing(ctx)
			if err != nil {
				if reply.Refusal == TakeoutProblemNone {
					reply.Refusal = TakeoutProblemOf(err)
				}
				return reply, nil
			}
			if standing.Copy != nil {
				// the app's own way back to a picked folder
				standing.Copy.PlaceId = ""
			}
			reply.Takeout = standing
			return reply, nil
		}}
	}
	plain := func(act func(ctx context.Context, takeout *Takeout) error) func(context.Context, *DaemonCall, *Takeout, *DaemonTakeoutReply) error {
		return func(ctx context.Context, call *DaemonCall, takeout *Takeout, reply *DaemonTakeoutReply) error {
			if err := decodeDaemonStorageParams(call, &DaemonTakeoutParams{}); err != nil {
				return err
			}
			return act(ctx, takeout)
		}
	}
	return []*DaemonMethod{
		method(DaemonMethodTakeoutStatus, false, plain(func(ctx context.Context, takeout *Takeout) error { return nil })),
		method(DaemonMethodTakeoutMeasure, false, plain(func(ctx context.Context, takeout *Takeout) error {
			takeout.Measure()
			return nil
		})),
		method(DaemonMethodTakeoutRoom, true, func(ctx context.Context, call *DaemonCall, takeout *Takeout, reply *DaemonTakeoutReply) error {
			params := &DaemonTakeoutPlaceParams{}
			if err := decodeDaemonStorageParams(call, params); err != nil {
				return err
			}
			dir, err := daemonStorageDir(params.Dir)
			if err != nil {
				return err
			}
			place, err := takeout.DirPlace(dir)
			if err != nil {
				return err
			}
			reply.Room, err = takeout.Room(ctx, place, params.Logins)
			return err
		}),
		method(DaemonMethodTakeoutStart, true, func(ctx context.Context, call *DaemonCall, takeout *Takeout, reply *DaemonTakeoutReply) error {
			params := &DaemonTakeoutStartParams{}
			if err := decodeDaemonStorageParams(call, params); err != nil {
				return err
			}
			dir, err := daemonStorageDir(params.Dir)
			if err != nil {
				return err
			}
			place, err := takeout.DirPlace(dir)
			if err != nil {
				return err
			}
			consent, err := daemonTakeoutConsent(ctx, daemon, call, takeout, place, params.Logins, params.Word)
			if err != nil {
				return err
			}
			if err := takeout.Begin(ctx, &TakeoutArgs{Place: place, Consent: consent, Logins: params.Logins}); err != nil {
				return err
			}
			jobs.hold(takeout.Wait)
			return nil
		}),
		method(DaemonMethodTakeoutGoOn, true, func(ctx context.Context, call *DaemonCall, takeout *Takeout, reply *DaemonTakeoutReply) error {
			params := &DaemonTakeoutStartParams{}
			if err := decodeDaemonStorageParams(call, params); err != nil {
				return err
			}
			state, err := takeout.kept()
			if err != nil {
				return err
			}
			if state.Copy == nil {
				return &TakeoutError{Problem: TakeoutProblemUnavailable}
			}
			dir := state.Copy.PlaceId
			if params.Dir != "" {
				if dir, err = daemonStorageDir(params.Dir); err != nil {
					return err
				}
			}
			place, err := takeout.DirPlace(dir)
			if err != nil {
				return err
			}
			consent, err := daemonTakeoutConsent(ctx, daemon, call, takeout, place, state.Copy.Logins, params.Word)
			if err != nil {
				return err
			}
			if err := takeout.GoOn(ctx, &TakeoutArgs{Place: place, Consent: consent}); err != nil {
				return err
			}
			jobs.hold(takeout.Wait)
			return nil
		}),
		method(DaemonMethodTakeoutCancel, true, plain(func(ctx context.Context, takeout *Takeout) error {
			takeout.Cancel()
			// the standing then says what it left
			takeout.Wait(ctx)
			return nil
		})),
		method(DaemonMethodTakeoutClearStopped, true, plain(func(ctx context.Context, takeout *Takeout) error { return takeout.ClearStopped(ctx) })),
		method(DaemonMethodTakeoutClearDone, true, plain(func(ctx context.Context, takeout *Takeout) error { return takeout.ClearDone(ctx) })),
	}
}

// How the person said yes to the copy that call asks for, asked right now, or why there is none.
func daemonTakeoutConsent(ctx context.Context, daemon *Daemon, call *DaemonCall, takeout *Takeout, place *TakeoutPlace, logins bool, word string) (TakeoutConsent, error) {
	if takeout.copies() {
		// before a prompt that would be for nothing
		return "", &TakeoutError{Problem: TakeoutProblemBusy}
	}
	if programDaemonUnderHarness(daemon)(ctx, call) {
		if programDaemonLostNetwork(daemon)(ctx, call) == nil {
			return "", ErrDaemonMethodPersonOnly
		}
		return "", &TakeoutError{Problem: TakeoutProblemUnlock, Err: &PersonUnlockRefusal{Reason: PersonUnlockKeysLost}}
	}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockTakeout, Network: call.promptNetwork(), Folder: place.Path}
	if logins {
		prompt.Purpose = PersonUnlockTakeoutLogins
	}
	err := call.askPerson(ctx, prompt)
	refusal := (*PersonUnlockRefusal)(nil)
	switch {
	case err == nil:
		takeout.setAsksWord(false)
		return TakeoutConsentUnlock, nil
	case !errors.As(err, &refusal) || !personUnlockNone[refusal.Reason]:
		return "", &TakeoutError{Problem: TakeoutProblemUnlock, Err: err}
	}
	takeout.setAsksWord(true)
	word = strings.TrimSpace(word)
	switch {
	case logins && (word != "" || takeout.stopped()):
		// no word gives the logins, and a copy that began with them doesn't go on without
		return "", &TakeoutError{Problem: TakeoutProblemUnlock, Err: err}
	case word == "":
		return "", &TakeoutError{Problem: TakeoutProblemWord}
	case !strings.EqualFold(word, TakeoutWord):
		return "", &TakeoutError{Problem: TakeoutProblemTyped}
	}
	return TakeoutConsentWord, nil
}
