//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's passkey calls (mail_passkey_daemon.go) over mail_secret_daemon_test.go's world and fake unlock: one
// unlock for one registration and for one signature, the prompt naming the site and the account; nothing made or signed
// without it, by nobody but the person's own app, whatever the caller claims; and a login that changed is not used.

package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The params of both calls, as the person's app sends them.
func testMailPasskeyParams(world *testMailSecretWorld) map[string]any {
	client := DaemonMailPasskeyClient{Challenge: []byte("a synthetic challenge of 32 b..."), Origin: "https://shop.example"}
	return map[string]any{
		DaemonMethodMailPasskeyCreate: &DaemonMailPasskeyCreateParams{
			MemberReviewScope: world.scope, EntryId: world.vault.login.EntryId, RpId: "shop.example",
			UserHandle: []byte("synthetic user handle"), UserName: "shopper", DaemonMailPasskeyClient: client, Replace: true,
		},
		DaemonMethodMailPasskeyAssert: &DaemonMailPasskeyAssertParams{
			MemberReviewScope: world.scope, EntryId: world.vault.login.EntryId, RpId: "shop.example",
			DaemonMailPasskeyClient: client, AllowCredentialIds: [][]byte{Id{0x61}.Bytes()},
		},
	}
}

// Why a passkey call's reply gives nothing, and whether it gives anything beside.
func testMailPasskeyRefusal(result any) (reason PersonUnlockReason, gives bool) {
	switch reply := result.(type) {
	case *DaemonMailPasskeyRegistration:
		return reply.Refused, len(reply.AttestationObject)+len(reply.CredentialId) != 0
	case *DaemonMailPasskeyAssertion:
		return reply.Refused, len(reply.Signature)+len(reply.CredentialId) != 0
	}
	return "", false
}

// Each call takes a prompt of its own that says what it does and for which site and account, and a second call takes
// another. The core hears that the person was verified because they were, and exactly what else the params name.
func TestMailPasskeyDaemonUsesOneUnlockForOneSignature(t *testing.T) {
	world := newTestMailSecretWorld(t)
	world.vault.login.PasskeySite, world.vault.login.PasskeyAccount = "login.shop.example", "otter"
	params := testMailPasskeyParams(world)
	session := make(chan struct{})
	for _, asked := range []struct {
		method string
		words  string
	}{
		{method: DaemonMethodMailPasskeyCreate, words: "make a passkey for a synthetic shop (shop.example), account otter@acme.example"},
		{method: DaemonMethodMailPasskeyAssert, words: "sign in with a passkey for login.shop.example, account otter"},
		{method: DaemonMethodMailPasskeyAssert, words: "sign in with a passkey for login.shop.example, account otter"},
	} {
		madeBefore := len(world.vault.created) + len(world.vault.asserted)
		answers := world.call(asked.method, session, params[asked.method], nil)
		shown := world.prompt()
		if words := shown.Words(); words != asked.words {
			t.Errorf("the prompt of %s says %q", asked.method, words)
		}
		world.vault.stateLock.Lock()
		made := len(world.vault.created) + len(world.vault.asserted)
		world.vault.stateLock.Unlock()
		if made != madeBefore {
			t.Fatalf("%s ran before the unlock", asked.method)
		}
		shown.answer <- nil
		answer := <-answers
		if reason, gives := testMailPasskeyRefusal(answer.result); answer.err != nil || reason != "" || !gives {
			t.Fatalf("%s: %+v, %v", asked.method, answer.result, answer.err)
		}
	}
	if len(world.vault.created) != 1 || len(world.vault.asserted) != 2 {
		t.Fatalf("%d made, %d signed", len(world.vault.created), len(world.vault.asserted))
	}
	if args := world.vault.created[0]; !args.Client.UserVerified || args.Login == nil || args.UserName != "shopper" ||
		string(args.UserHandle) != "synthetic user handle" || args.Client.Origin != "https://shop.example" || !args.Replace {
		t.Errorf("the creation's args %+v", args)
	}
	if args := world.vault.asserted[0]; !args.Client.UserVerified || args.Login == nil || len(args.AllowCredentialIds) != 1 ||
		string(args.Client.Challenge) != "a synthetic challenge of 32 b..." {
		t.Errorf("the assertion's args %+v", args)
	}
	log := world.log.text()
	if strings.Count(log, "unlocked for it") != 3 {
		t.Errorf("the log %q", log)
	}
	for _, kept := range []string{"synthetic", "shop.example", "otter", world.vault.login.EntryId.String()} {
		if strings.Contains(log, kept) {
			t.Errorf("the log holds %q", kept)
		}
	}
}

// Nobody but the person's own app reaches a prompt or the vault, nor a caller that says itself that the person was
// verified, and a request the vault would refuse raises no prompt.
func TestMailPasskeyDaemonRefusesBeforeAnyPrompt(t *testing.T) {
	world := newTestMailSecretWorld(t)
	params := func(edit func(kv map[string]any)) func(call *DaemonCall) {
		return func(call *DaemonCall) {
			kv := map[string]any{}
			if err := json.Unmarshal(call.Params, &kv); err != nil {
				t.Fatal(err)
			}
			edit(kv)
			call.Params, _ = json.Marshal(kv)
		}
	}
	for method, asked := range testMailPasskeyParams(world) {
		for _, refused := range []struct {
			when string
			edit func(call *DaemonCall)
			err  error
		}{
			{when: "unconfirmed", edit: func(call *DaemonCall) { call.Confirmed = false }, err: ErrMailSecretPersonOnly},
			{when: "a hook", edit: func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook }, err: ErrMailSecretPersonOnly},
			{when: "an agent's session", edit: func(call *DaemonCall) { call.Agent = &SidecarAgent{} }, err: ErrMailSecretPersonOnly},
			{when: "a container", edit: func(call *DaemonCall) { call.Hello.fromContainer = true }, err: ErrMailSecretPersonOnly},
			{when: "under a harness", edit: func(call *DaemonCall) { call.Hello.PeerPid = 200 }, err: ErrMailSecretPersonOnly},
			{when: "a process nobody can name", edit: func(call *DaemonCall) { call.Hello.PeerPid = 0 }, err: ErrMailSecretPersonOnly},
			{when: "a claimed verification", edit: params(func(kv map[string]any) { kv["user_verified"] = true }), err: ErrMailSecretInvalid},
			{when: "no login", edit: params(func(kv map[string]any) { delete(kv, "entry_id") }), err: ErrMailSecretInvalid},
			{when: "another site", edit: params(func(kv map[string]any) { kv["rp_id"] = "other.example" }), err: ErrMailPasskeyRpMismatch},
		} {
			answer := <-world.call(method, make(chan struct{}), asked, refused.edit)
			if _, gives := testMailPasskeyRefusal(answer.result); !errors.Is(answer.err, refused.err) || gives {
				t.Errorf("%s, %s: %+v, %v", method, refused.when, answer.result, answer.err)
			}
			world.untouched(method + ", " + refused.when)
		}
	}
	if len(world.vault.created)+len(world.vault.asserted) != 0 {
		t.Error("a refused call made or signed something")
	}
}

// With no unlock, one the person turned down, one for a login that changed meanwhile, or a caller that left, nothing is
// made and nothing is signed, and the app hears why.
func TestMailPasskeyDaemonMakesNothingWithoutTheUnlock(t *testing.T) {
	for _, method := range []string{DaemonMethodMailPasskeyCreate, DaemonMethodMailPasskeyAssert} {
		for _, refused := range []struct {
			when   string
			answer error
			reason PersonUnlockReason
			before func(world *testMailSecretWorld, session chan struct{})
		}{
			{when: "a server without a desktop", answer: &PersonUnlockRefusal{Reason: PersonUnlockNoAgent}, reason: PersonUnlockNoAgent},
			{when: "turned down", answer: &PersonUnlockRefusal{Reason: PersonUnlockDeclined}, reason: PersonUnlockDeclined},
			{when: "the login changed", reason: PersonUnlockChanged, before: func(world *testMailSecretWorld, session chan struct{}) {
				world.vault.stateLock.Lock()
				defer world.vault.stateLock.Unlock()
				world.vault.changed = true
			}},
			{when: "another Sidecar", reason: PersonUnlockEnded, before: func(world *testMailSecretWorld, session chan struct{}) {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				world.replaced = true
			}},
		} {
			world := newTestMailSecretWorld(t)
			session := make(chan struct{})
			answers := world.call(method, session, testMailPasskeyParams(world)[method], nil)
			shown := world.prompt()
			if refused.before != nil {
				refused.before(world, session)
			}
			shown.answer <- refused.answer
			answer := <-answers
			if reason, gives := testMailPasskeyRefusal(answer.result); answer.err != nil || reason != refused.reason || gives {
				t.Errorf("%s, %s: %+v, %v", method, refused.when, answer.result, answer.err)
			}
			if len(world.vault.created)+len(world.vault.asserted) != 0 {
				t.Errorf("%s, %s: something was made or signed", method, refused.when)
			}
		}
	}
}

// An app names the member who is signed in to it, and a call that names another, or none, reaches no prompt.
func TestMailPasskeyDaemonRefusesAWrongOrMissingMember(t *testing.T) {
	world := newTestMailSecretWorld(t)
	for method, asked := range testMailPasskeyParams(world) {
		for when, edit := range map[string]func(kv map[string]any){
			"another member":       func(kv map[string]any) { kv["member_id"] = NewId() },
			"no member":            func(kv map[string]any) { delete(kv, "member_id") },
			"another device":       func(kv map[string]any) { kv["sidecar_id"] = NewId() },
			"an earlier enrolment": func(kv map[string]any) { kv["generation"] = 2 },
		} {
			answer := <-world.call(method, make(chan struct{}), asked, func(call *DaemonCall) {
				kv := map[string]any{}
				if err := json.Unmarshal(call.Params, &kv); err != nil {
					t.Fatal(err)
				}
				edit(kv)
				call.Params, _ = json.Marshal(kv)
			})
			if _, gives := testMailPasskeyRefusal(answer.result); !errors.Is(answer.err, ErrMemberTeamScopeRefused) || gives {
				t.Errorf("%s, %s: %+v, %v", method, when, answer.result, answer.err)
			}
			world.untouched(method + ", " + when)
		}
	}
	if len(world.vault.created)+len(world.vault.asserted) != 0 {
		t.Error("a refused call made or signed something")
	}
}

// The unlock for site A signs in to site A. A call for site B that comes while A's prompt is open ends both, and one
// that comes after it has a prompt of its own, naming B, without which it signs nothing.
func TestMailPasskeyDaemonUnlockForOneSiteIsNotAnothers(t *testing.T) {
	newWorld := func() (world *testMailSecretWorld, siteA any, siteB any) {
		world = newTestMailSecretWorld(t)
		world.vault.login.PasskeySite, world.vault.login.PasskeyAccount = "shop.example", "otter"
		world.vault.other = MailSecretLogin{EntryId: evsTestId("the bank's login"), PasskeySite: "bank.example", PasskeyAccount: "heron"}
		siteA = testMailPasskeyParams(world)[DaemonMethodMailPasskeyAssert]
		other := *siteA.(*DaemonMailPasskeyAssertParams)
		other.EntryId, other.RpId = world.vault.other.EntryId, "bank.example"
		return world, siteA, &other
	}

	// while A's prompt is open
	world, siteA, siteB := newWorld()
	first := world.call(DaemonMethodMailPasskeyAssert, make(chan struct{}), siteA, nil)
	shown := world.prompt()
	second := <-world.call(DaemonMethodMailPasskeyAssert, make(chan struct{}), siteB, nil)
	// the person's yes to A's prompt comes too late for either
	shown.answer <- nil
	for when, answer := range map[string]testMailSecretAnswer{"site A": <-first, "site B": second} {
		if reason, gives := testMailPasskeyRefusal(answer.result); answer.err != nil || reason != PersonUnlockOtherAsked || gives {
			t.Fatalf("%s: %+v, %v", when, answer.result, answer.err)
		}
	}

	if len(world.vault.asserted) != 0 {
		t.Fatalf("signed %+v", world.vault.asserted)
	}

	// after A's
	world, siteA, siteB = newWorld()
	first = world.call(DaemonMethodMailPasskeyAssert, make(chan struct{}), siteA, nil)
	world.prompt().answer <- nil
	if answer := <-first; answer.err != nil || len(answer.result.(*DaemonMailPasskeyAssertion).Signature) == 0 {
		t.Fatalf("site A: %+v, %v", answer.result, answer.err)
	}
	answers := world.call(DaemonMethodMailPasskeyAssert, make(chan struct{}), siteB, nil)
	shown = world.prompt()
	if words := shown.Words(); words != "sign in with a passkey for bank.example, account heron" {
		t.Errorf("site B's prompt says %q", words)
	}
	shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	if reason, gives := testMailPasskeyRefusal((<-answers).result); reason != PersonUnlockDeclined || gives {
		t.Errorf("site B after site A's unlock: %s, gives %t", reason, gives)
	}
	if len(world.vault.asserted) != 1 || world.vault.asserted[0].EntryId != world.vault.login.EntryId || world.vault.asserted[0].RpId != "shop.example" {
		t.Errorf("signed %+v", world.vault.asserted)
	}
}

// An unlock is used once: the same request again, on the same session, has a prompt of its own and signs nothing until
// the person answers that.
func TestMailPasskeyDaemonUnlockIsUsedOnce(t *testing.T) {
	world := newTestMailSecretWorld(t)
	params := testMailPasskeyParams(world)
	for _, method := range []string{DaemonMethodMailPasskeyCreate, DaemonMethodMailPasskeyAssert} {
		session := make(chan struct{})
		used := func() int {
			world.vault.stateLock.Lock()
			defer world.vault.stateLock.Unlock()
			return len(world.vault.created) + len(world.vault.asserted)
		}
		before := used()
		answers := world.call(method, session, params[method], nil)
		world.prompt().answer <- nil
		if answer := <-answers; answer.err != nil || used() != before+1 {
			t.Fatalf("%s: %+v, %v", method, answer.result, answer.err)
		}
		answers = world.call(method, session, params[method], nil)
		again := world.prompt()
		if used() != before+1 {
			t.Fatalf("%s ran again before its own unlock", method)
		}
		again.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		if reason, gives := testMailPasskeyRefusal((<-answers).result); reason != PersonUnlockDeclined || gives || used() != before+1 {
			t.Errorf("%s again under the used unlock: %s, gives %t", method, reason, gives)
		}
	}
}
