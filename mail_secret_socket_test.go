//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// mail.secret.reveal over ur daemon's own socket, with the member's signed enrollment as its scope and a fake unlock.

package sidecar

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// A daemon that hosts the member's own network over its socket, the unlock's methods on a fake unlock and a fake vault
// of one login, and the params of the person's app for its password.
func startTestMailSecretDaemon(t *testing.T) (*testDaemon, *Sidecar, *testPersonUnlock, *testMailSecretVault, *DaemonMailSecretRevealParams) {
	t.Helper()
	core, net, _ := newTestDaemonTeamReadScope(t, SidecarStateOnline)
	identity := core.Identity()
	started := startTestDaemon(t, nil)
	if err := started.daemon.AddSidecar(identity.NetworkId, core); err != nil {
		t.Fatal(err)
	}
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	started.daemon.SetPersonUnlock(unlock)
	vault := &testMailSecretVault{
		login:       MailSecretLogin{EntryId: evsTestId("the shop's login"), Site: "shop.example", HasPassword: true},
		fieldValues: map[MailSecretField]string{MailSecretPassword: "a synthetic password"},
	}
	for _, method := range DaemonMailSecretMethods(&DaemonMailSecretArgs{
		UnderHarness: programDaemonUnderHarness(started.daemon),
		LostNetwork:  programDaemonLostNetwork(started.daemon),
		Unlock:       started.daemon.PersonUnlock,
		Mail:         func(*Sidecar) (DaemonMailSecretClient, error) { return vault, nil },
	}) {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return started, core, unlock, vault, &DaemonMailSecretRevealParams{
		MemberReviewScope: MemberReviewScope{
			Network: identity.NetworkId.String(), SidecarId: identity.SidecarId, Generation: identity.Generation, MemberId: net.ownerMemberId,
		},
		EntryId: vault.login.EntryId, Field: MailSecretPassword,
	}
}

// The person's app gets the one value in the answer to its own call, after an unlock, and only with the enrollment it
// is on. An app that closes takes the prompt with it. A call nobody confirmed and a hook reach nothing.
func TestMailSecretOverTheDaemonSocket(t *testing.T) {
	started, _, unlock, vault, params := startTestMailSecretDaemon(t)
	ctx := t.Context()
	app := dialTestDaemon(t, started, DaemonModeControl)
	for range 2 {
		go func() { (<-unlock.prompts).answer <- nil }()
		reply := &DaemonMailSecretReply{}
		if err := app.Call(ctx, DaemonMethodMailSecretReveal, params, true, reply); err != nil || string(reply.Value) != "a synthetic password" {
			t.Fatalf("unlocked: %+v, %v", reply, err)
		}
	}

	var refused *DaemonRpcError
	if err := app.Call(ctx, DaemonMethodMailSecretReveal, params, false, nil); !errors.As(err, &refused) || refused.Code != DaemonRpcConfirmationRequired {
		t.Errorf("unconfirmed: %v", err)
	}
	if err := dialTestDaemon(t, started, DaemonModeHook).Call(ctx, DaemonMethodMailSecretReveal, params, true, nil); !errors.As(err, &refused) || refused.Code != DaemonRpcConfirmationRequired {
		t.Errorf("a hook: %v", err)
	}
	other := *params
	other.Generation += 1
	if err := app.Call(ctx, DaemonMethodMailSecretReveal, &other, true, nil); !errors.As(err, &refused) || refused.Code != DaemonRpcFailed {
		t.Errorf("another enrollment: %v", err)
	}

	closing := dialTestDaemon(t, started, DaemonModeControl)
	closingCtx, closeApp := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() { ended <- closing.Call(closingCtx, DaemonMethodMailSecretReveal, params, true, nil) }()
	<-unlock.prompts
	closeApp()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("a closed app: %v", err)
	}
	if _, secretReads := vault.reads(); secretReads != 2 {
		t.Errorf("%d secrets were read, want the two the person unlocked", secretReads)
	}
}

// While another network on this computer has lost its keys, the person's own app gets no password of its own network
// either, and reads which network that is: a session of it may run still. Once that network opens again, or its new
// device is enrolled, the password is shown. A process that a network knows as a harness's hears nothing of the loss.
func TestMailSecretWaitsForAnotherNetworksLostKeys(t *testing.T) {
	for _, mended := range []struct {
		when string
		mend func(t *testing.T, world *startOverTestWorld)
		// refused still, between the start over and the new device's enrollment
		between func(t *testing.T, world *startOverTestWorld)
	}{
		{when: "opened again", mend: func(t *testing.T, world *startOverTestWorld) {
			putBackendFile(t, world.backend, keychainWrapPath(world.api.networkId), world.keychainWrap)
		}},
		{when: "started new", between: func(t *testing.T, world *startOverTestWorld) {
			world.confirm(t)
		}, mend: func(t *testing.T, world *startOverTestWorld) {
			if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{
				MintChild: func(context.Context, []byte) (*SidecarAuthClientResult, error) {
					clientId := NewId()
					return &SidecarAuthClientResult{
						ClientId: clientId, ByClientJwt: testPairChildToken(world.api.networkId, clientId, true),
						AdminRefused: true, StrictExp: true,
					}, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		}},
	} {
		func(t *testing.T) {
			world := newStartOverTestWorld(t)
			started, core, unlock, vault, params := startTestMailSecretDaemon(t)
			if err := started.daemon.AddSidecar(world.api.networkId, world.sidecar); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			app := dialTestDaemon(t, started, DaemonModeControl)
			refusedFor := func(when string) {
				t.Helper()
				for method, asked := range map[string]any{
					DaemonMethodMailSecretReveal:     params,
					DaemonMethodMailPasswordGenerate: &DaemonMailPasswordGenerateParams{MemberReviewScope: params.MemberReviewScope, Length: 24},
					DaemonMethodMailPasswordRotate: &DaemonMailPasswordRotateParams{
						MemberReviewScope: params.MemberReviewScope, EntryId: params.EntryId, Password: "a new one",
					},
					DaemonMethodMailPasskeyCreate: &DaemonMailPasskeyCreateParams{MemberReviewScope: params.MemberReviewScope, EntryId: params.EntryId},
					DaemonMethodMailPasskeyAssert: &DaemonMailPasskeyAssertParams{MemberReviewScope: params.MemberReviewScope, EntryId: params.EntryId},
				} {
					reply := &DaemonMailSecretReply{}
					err := app.Call(ctx, method, asked, true, reply)
					if err != nil || reply.Refused != PersonUnlockKeysLost || len(reply.Value) != 0 ||
						reply.LostNetworkId == nil || *reply.LostNetworkId != world.api.networkId {
						t.Fatalf("%s, %s: %+v, %v", when, method, reply, err)
					}
				}
				if _, secretReads := vault.reads(); secretReads != 0 || len(unlock.prompts) != 0 || len(vault.rotations) != 0 {
					t.Fatalf("%s: %d secrets read, %d prompts, %d new passwords", when, secretReads, len(unlock.prompts), len(vault.rotations))
				}
			}
			refusedFor("lost")

			runs, err := core.Runs()
			if err != nil {
				t.Fatal(err)
			}
			own, err := SystemProcessTable().Process(os.Getpid())
			if err != nil {
				t.Skipf("this system names no process: %v", err)
			}
			run := &RunFile{RunId: NewId(), Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}
			if err := runs.Create(ctx, run); err != nil {
				t.Fatal(err)
			}
			var refusal *DaemonRpcError
			reply := &DaemonMailSecretReply{}
			if err := app.Call(ctx, DaemonMethodMailSecretReveal, params, true, reply); !errors.As(err, &refusal) || refusal.Code != DaemonRpcFailed || reply.Refused != "" {
				t.Fatalf("a harness's shell: %+v, %v", reply, err)
			}
			// the harness's process is another now
			if err := runs.SetProcess(ctx, run.RunId, ProcessIdentity{Pid: 1 << 30, StartMillis: 1}); err != nil {
				t.Fatal(err)
			}

			if mended.between != nil {
				mended.between(t, world)
				refusedFor("started over, no new device yet")
			}
			mended.mend(t, world)
			reply = &DaemonMailSecretReply{}
			answered := make(chan error, 1)
			go func() { answered <- app.Call(ctx, DaemonMethodMailSecretReveal, params, true, reply) }()
			select {
			case shown := <-unlock.prompts:
				shown.answer <- nil
			case err := <-answered:
				t.Fatalf("%s: no prompt, %+v, %v", mended.when, reply, err)
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: no prompt opened", mended.when)
			}
			if err := <-answered; err != nil || string(reply.Value) != "a synthetic password" {
				t.Fatalf("%s: %+v, %v", mended.when, reply, err)
			}
		}(t)
	}
}
