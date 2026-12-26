//go:build !ios_extension && !sidecar_http && !js

// A send held to the daemon's credentials, on the safety rules' own fixture, which the page's test build leaves out with
// the rest of safety_rules_test.go.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// A tainted run's message into the member's own enclave, held to the daemon's credentials: an ordinary one names no rule
// that asks, so the device's check may decide it; one that carries a credential, and any where the credentials do not
// read, holds the secret rule, for the person.
func TestTaintedSendIntoOwnEnclaveReadsTheDaemonsCredentials(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	gate := &testAgentsGate{}
	caller := &AgentsToolCaller{Agent: "orchestrator", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize,
		TaintReasons: func() []RunTaintReason { return []RunTaintReason{RunTaintUntrustedData} }}
	held := &testSafetySecrets{credential: "fixture credential"}
	for _, check := range []struct {
		name    string
		body    string
		secrets func() (SafetySecretMatcher, error)
		rules   []uint32
	}{
		{name: "ordinary words", body: "The visit is on 4 March 2027 at noon.", secrets: func() (SafetySecretMatcher, error) { return held, nil }, rules: nil},
		{name: "a credential", body: "It is fixture credential.", secrets: func() (SafetySecretMatcher, error) { return held, nil }, rules: []uint32{uint32(SafetyRuleSecret)}},
		{name: "unread credentials", body: "The visit is on 4 March 2027 at noon.", secrets: func() (SafetySecretMatcher, error) { return held, ErrSidecarStoreLocked }, rules: []uint32{uint32(SafetyRuleSecret)}},
		{name: "no credentials", body: "The visit is on 4 March 2027 at noon.", secrets: nil, rules: []uint32{uint32(SafetyRuleSecret)}},
	} {
		tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }, Secrets: check.secrets})
		if err != nil {
			t.Fatal(err)
		}
		pending := &ApprovalPendingError{}
		if _, err := tools.Send(env.world.ctx, caller, &AgentSendToolArgs{To: "builder", Body: check.body}); !errors.As(err, &pending) {
			t.Fatalf("%s: %v", check.name, err)
		}
		stored, err := ParseStoredCanonicalAction(gate.presented[len(gate.presented)-1])
		if err != nil {
			t.Fatal(err)
		}
		if rules := stored.Action.GetAuto().GetRules(); !slices.Equal(rules, check.rules) {
			t.Fatalf("%s: rules %v, want %v", check.name, rules, check.rules)
		}
	}
}

// The person's ur in a tainted run holds the message to this device's credentials too: ordinary words name no rule that
// asks, and a credential of the device names the secret rule.
func TestTaintedUrSendReadsTheDaemonsCredentials(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	sidecar := newTestComputeCustodySidecar(t)
	const credential = "synthetic-credential-0123456789abcdef"
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, &testComputeCustodySource{credentials: [][]byte{[]byte(credential)}})
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	run := &AgentsAncestorRun{Bound: true, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	for _, check := range []struct {
		body  string
		rules []uint32
	}{
		{body: "The visit is on 4 March 2027 at noon.", rules: nil},
		{body: "It is " + credential + ".", rules: []uint32{uint32(SafetyRuleSecret)}},
	} {
		gate := &testAgentsGate{}
		pending := &ApprovalPendingError{}
		if _, err := daemonAgentsRunSend(env.world.ctx, env.laptop, sidecar, "orchestrator", &AgentPersonSendArgs{To: "builder", Body: check.body}, run, gate.authorize); !errors.As(err, &pending) {
			t.Fatalf("%q: %v", check.body, err)
		}
		stored, err := ParseStoredCanonicalAction(gate.presented[0])
		if err != nil {
			t.Fatal(err)
		}
		if rules := stored.Action.GetAuto().GetRules(); !slices.Equal(rules, check.rules) {
			t.Errorf("%q: rules %v, want %v", check.body, rules, check.rules)
		}
	}
}

// A send that an agent under a harness makes through the daemon asks the member's own settings of the enclave it goes to.
// Without them the person's card would name no enclave, and one that reaches nothing would ask.
func TestDaemonSendIntoOwnEnclaveAsksItsSettings(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	asked := 0
	store, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{Self: func() (Id, error) {
		asked += 1
		return Id{}, ErrSidecarNoIdentity
	}, Authority: func() (MemberHarnessConfigAuthority, error) { return nil, ErrSidecarNoIdentity }})
	if err != nil {
		t.Fatal(err)
	}
	core := testComputeSidecar()
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, func(*Sidecar) (*sidecarModels, error) { return &sidecarModels{enclaves: store}, nil }, nil)}))
	gate := &testAgentsGate{}
	pending := &ApprovalPendingError{}
	if _, err := daemonAgentsRunSend(env.world.ctx, env.laptop, core, "orchestrator", &AgentPersonSendArgs{To: "builder", Body: "run the tests"}, nil, gate.authorize); !errors.As(err, &pending) {
		t.Fatalf("the send: %v", err)
	}
	if asked == 0 {
		t.Fatal("the daemon's send asked no settings of the enclave it goes to")
	}
}
