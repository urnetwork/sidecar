// SAFE-M13-09 and QD-1676. Exercise the spending daemon's registered gate. Synthetic signatures stand in
// for issuance. The person's settings and acknowledgment (SAFE-M13-10) are outside this test.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"google.golang.org/protobuf/proto"
)

// The entire effect of a fixture fetch is to remember which signed decision the gate spent under its key.
type testUrApprovalEffects map[string]*sidecar.ApprovalSpend

func (self testUrApprovalEffects) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := sidecar.ApprovalSpendFromContext(ctx)
	if !ok || len(key) == 0 || self[string(key)] != nil {
		return nil, errors.New("unreserved or repeated fixture fetch")
	}
	self[string(key)] = spend
	return bytes.Clone(key), nil
}

func (self testUrApprovalEffects) lookup(_ context.Context, canonical, key []byte) (*sidecar.SidecarOutcome, error) {
	if spend := self[string(key)]; spend != nil && bytes.Equal(spend.Action, canonical) {
		return &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, EffectRef: bytes.Clone(key)}, nil
	}
	return &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeNotDone}, nil
}

// A real request filed by the installed gate in the synthetic member's vault.
type testUrApprovalFetch struct {
	action  *sidecar.SidecarAction
	request *sidecar.StoredApprovalRequest
}

// The requester signs a fixture verdict on the stored request while the network still allows channel 4.
func (self *testUrApprovalFetch) automatic(t *testing.T, running *sidecar.Sidecar, member sidecar.Id, pin *bridge.AuthPin) *bridge.Signed {
	t.Helper()
	payload := []byte(sidecar.SafetyActionPayload(self.request.Action.Action))
	model := sha256.Sum256([]byte("fixture model"))
	entry, err := sidecar.NewSafetyVerdictEntry(&sidecar.SafetyVerdict{
		Verdict: sidecar.SafetyVerdictAllow, Reason: sidecar.SafetyReasonClean,
		Model: "fixture", ModelSha256: hex.EncodeToString(model[:]),
		Threshold: sidecar.DefaultSafetySettings().DefaultThresholdBasisPoints, RunCount: 1, DayCount: 1,
		Payload: &sidecar.SafetyInput{Sha256: sha256.Sum256(payload), ByteCount: len(payload), Score: &sidecar.SafetyScore{WindowCount: 1}},
	}, self.request.ApprovalId(), self.request.Request.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := running.SignAutoDecision(self.request, member, pin, entry)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := sidecar.ParseStoredApprovalDecision(stored)
	if err != nil || !decision.Binds(self.request) {
		t.Fatalf("automatic decision did not bind its request: %v", err)
	}
	return decision.Signed
}

// The same member's other enrolled device answers the requester's pending request at the new pin.
func (self *testUrApprovalFetch) byPhone(t *testing.T, phone *sidecar.Sidecar, member sidecar.Id, pin *bridge.AuthPin) *bridge.Signed {
	t.Helper()
	request := self.request.Request
	digest := self.request.Sha256()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalDecision{
		ApprovalId: request.GetApprovalId(), RequestSha256: digest[:], PayloadSha256: request.GetPayloadSha256(),
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: request.GetNotAfterMillis(),
		ApproverMemberId: member.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: request.GetRequesterSidecarId(), AuthPin: pin, Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := phone.Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Ur bridge installs the daemon gate. Only its authority changes as the signed policy moves from allow to
// deny. A previously unspent automatic decision loses its authority, while a person's device still approves.
func TestDaemonBridgeApprovalAtVerifiedHead(t *testing.T) {
	gather, proxy := urDiscoveryGathererOf, urDiscoveryProxyOf
	urDiscoveryGathererOf, urDiscoveryProxyOf = nil, nil
	t.Cleanup(func() { urDiscoveryGathererOf, urDiscoveryProxyOf = gather, proxy })
	world, running, _, _, vault, _ := hostedRecordNote(t, false)
	network := world.networks[0]
	member := network.Owner().MemberId
	network.Sync() // include the hosted vault's RepoCreate before the next signed head
	instance, err := world.net.StartInstance("phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	phone, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	requester := running.Identity().SidecarId
	if phone.Identity().SidecarId == requester {
		t.Fatal("the approver must be another device")
	}
	network.AdmitSidecar(network.Owner(), phone.Identity(), member, 0)
	if !network.State().AuthFeatureOn(sidecar.AuthFeatureComputePolicy) {
		network.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureComputePolicy)})
	}
	world.saveBlock(network, 80)
	_, allow := network.SaveAclPolicy([]byte(`{"compute":{"approvals":{"auto":true}}}`), nil)
	follower := running.ConfigFollower()
	client := follower.Client()
	kind := sidecar.SidecarActionFetchUnlistedUrl
	awaitPolicy := func(pin *bridge.AuthPin, want bool) *sidecar.AclLocalPolicy {
		t.Helper()
		world.standing(running, network)
		if !proto.Equal(client.State().Pin(), pin) {
			t.Fatal("the daemon did not verify the signed policy pin")
		}
		for {
			local, changed := follower.AclFollower().Local()
			if local != nil && proto.Equal(follower.AclEngine().Pin(), pin) {
				action := &protocol.CanonicalAction{Kind: uint32(kind)}
				if got, err := running.ApprovalAutoAllowed(kind, action); err != nil || got != want {
					t.Fatalf("installed automatic policy at %d: %t, %v, want %t", pin.GetVersion(), got, err, want)
				}
				return local
			}
			select {
			case <-changed:
			case <-world.ctx.Done():
				t.Fatalf("no installed policy at %d", pin.GetVersion())
			}
		}
	}
	oldLocal := awaitPolicy(allow, true)
	if _, err := running.ApprovalGate(); !errors.Is(err, sidecar.ErrApprovalNoState) {
		t.Fatalf("the gate already stood before ur bridge: %v", err)
	}

	// A single private control socket below the test's short TMPDIR. No tun, forwarded port or fetch is opened.
	directory, err := os.MkdirTemp("", "ur-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	daemon := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{daemon: daemon, bridges: world.bridges}
		for _, method := range urBridgeMethods(target) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(world.ctx, []string{"ur", "bridge"}); code != urExitOk {
		t.Fatalf("ur bridge returned %d: %s", code, stderr)
	}
	built := world.heldBridges()[network.NetworkId()]
	if built == nil {
		t.Fatal("no network was built by ur bridge")
	}
	world.awaitEnforcing(built)
	gate, err := running.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := running.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	effects := testUrApprovalEffects{}
	t.Cleanup(running.RegisterEffectLookup(kind, effects.lookup))
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := sidecar.NewId()
	if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: runId}); err != nil {
		t.Fatal(err)
	}
	if err := runs.Taint(world.ctx, runId, sidecar.RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	pending := func(path string) *testUrApprovalFetch {
		t.Helper()
		url := "https://fixture.example/" + path
		auto := sidecar.SafetyAutoFields(kind, &sidecar.SafetyAutoFacts{Text: url, Secrets: sidecar.NewSecretMatcher(nil, nil)}, nil)
		stored, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(kind), Host: "fixture.example", Url: url, TaintReasons: []string{string(sidecar.RunTaintWebTool)}, Auto: auto,
		})
		if err != nil {
			t.Fatal(err)
		}
		action, err := sidecar.NewSidecarAction(stored, sidecar.SidecarRiskNormal, sidecar.SidecarRiskNormal, &runId, nil)
		if err != nil {
			t.Fatal(err)
		}
		action.Effect = effects
		var wait *sidecar.ApprovalPendingError
		if err := running.Authorize(world.ctx, action, nil); !errors.As(err, &wait) {
			t.Fatalf("%s: expected a pending request, got %v", path, err)
		}
		state, err := ledger.State(wait.ApprovalId)
		if err != nil {
			t.Fatal(err)
		}
		request, err := sidecar.ParseStoredApprovalRequest(state.Request)
		if err != nil || !request.Request.GetTainted() || !bytes.Equal(request.Action.Bytes, stored.Bytes) ||
			len(state.Decisions) != 0 || len(state.Reserves) != 0 {
			t.Fatalf("%s: expected a tainted unspent request: %v", path, err)
		}
		for _, row := range state.Rows {
			if row.Kind == sidecar.ApprovalLedgerFiled {
				var filed sidecar.ApprovalFiledRow
				if err := json.Unmarshal(row.Body, &filed); err != nil || filed.Spooled || filed.LogId != vault {
					t.Fatalf("%s: request did not reach the member vault: %v", path, err)
				}
				return &testUrApprovalFetch{action: action, request: request}
			}
		}
		t.Fatalf("%s: no filed request", path)
		return nil
	}
	spend := func(fetch *testUrApprovalFetch, signed *bridge.Signed, want sidecar.SpendRefusalCode) {
		t.Helper()
		if current, err := running.ApprovalGate(); err != nil || current != gate {
			t.Fatalf("the original bridge gate no longer stands: %v", err)
		}
		before := len(effects)
		err := running.Authorize(world.ctx, fetch.action, signed)
		if sidecar.SpendRefusalCodeOf(err) != want || (err == nil) != (want == "") {
			t.Fatalf("%s: spend returned %v, want %q", fetch.request.Action.Action.GetUrl(), err, want)
		}
		id := fetch.request.ApprovalId()
		state, err := ledger.State(id)
		if err != nil || len(state.Decisions) != 1 {
			t.Fatalf("expected one verified decision in the inbox: %v", err)
		}
		decision, err := sidecar.ParseStoredApprovalDecision(state.Decisions[0])
		if err != nil || !proto.Equal(decision.Signed, signed) {
			t.Fatalf("the inbox kept another decision: %v", err)
		}
		if want != "" {
			if len(effects) != before || fetch.action.Outcome != nil || len(state.Reserves) != 0 || len(state.Outcomes) != 0 {
				t.Fatal("a refused automatic decision reserved or ran an effect")
			}
			return
		}
		key := sidecar.ApprovalEffectKey(id, fetch.request.Action.ActionId(id))
		got := effects[string(key[:])]
		if len(effects) != before+1 || got == nil || got.ApprovalId != id || !bytes.Equal(got.Action, fetch.action.Canonical) ||
			len(got.Decisions) != 1 || !bytes.Equal(got.Decisions[0], state.Decisions[0]) ||
			len(state.Reserves) != 1 || !bytes.Equal(state.Reserves[0].EffectKey, key[:]) ||
			len(state.Outcomes) != 1 || state.Outcomes[0].State != sidecar.ApprovalOutcomeDone ||
			fetch.action.Outcome == nil || !bytes.Equal(fetch.action.Outcome.EffectRef, key[:]) {
			t.Fatal("the gate did not record exactly the signed decision's one use")
		}
	}

	allowed := pending("allow")
	spend(allowed, allowed.automatic(t, running, member, allow), "")
	stale := pending("stale")
	automatic := stale.automatic(t, running, member, allow)
	// Intake before the change verifies the signature at the old head without reserving a use.
	stored, err := proto.Marshal(automatic)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := gate.Inbox().Receive(world.ctx, stored); err != nil || id != stale.request.ApprovalId() {
		t.Fatalf("the original gate did not accept the unspent automatic decision: %v", err)
	}
	// Each phone answer needs its own request because a gate keeps
	// the first decision per approver, and both signatures here speak for the same member.
	human := pending("phone")
	site := sidecartest.BarrierSite("acl_engine.install.before", requester.String())
	barriers := world.net.Barriers()
	if sidecartest.HooksLinked {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	_, deny := network.SaveAclPolicy([]byte(`{"compute":{"approvals":{"auto":false}}}`), nil)
	if deny.GetVersion() <= allow.GetVersion() {
		t.Fatal("the signed deny did not advance the policy")
	}
	if sidecartest.HooksLinked {
		// WaitFor only returns after the callback that installs the engine. A notice prompts the same
		// follow without waiting on the callback we deliberately hold.
		client.ReceiveNotice(sidecar.PushNotice{Topic: sidecar.PushTopicTeam, Version: deny.GetVersion()})
		if err := barriers.AwaitHeld(world.ctx, site, ""); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if err := barriers.Release(site); err != nil {
					t.Error(err)
				}
			}()
			if !proto.Equal(client.State().Pin(), deny) || !proto.Equal(follower.AclEngine().Pin(), allow) || follower.AclLocal() != oldLocal {
				t.Fatal("the hold did not separate the verified deny from the installed allow")
			}
			spend(stale, automatic, sidecar.SpendRefusalEvidence)
			spend(human, human.byPhone(t, phone, member, deny), "")
		}()
	}
	if awaitPolicy(deny, false) == oldLocal {
		t.Fatal("the deny reused the previous head's local policy")
	}
	spend(stale, automatic, sidecar.SpendRefusalEvidence)
	if sidecartest.HooksLinked {
		human = pending("installed")
	}
	spend(human, human.byPhone(t, phone, member, deny), "")
}

// The kinds a network's lookups stand for.
type testUrEffectLookups map[sidecar.SidecarActionKind]sidecar.SidecarEffectLookup

func (self testUrEffectLookups) RegisterEffectLookup(kind sidecar.SidecarActionKind, lookup sidecar.SidecarEffectLookup) func() {
	self[kind] = lookup
	return func() { delete(self, kind) }
}

// A network that bridges settles its forwards and its person's requests to manage another member's agents, with or
// without a team directory, until it closes.
func TestUrGrantLookups(t *testing.T) {
	lookups := testUrEffectLookups{}
	remove := registerUrGrantLookups(lookups, sidecar.NewAclGrantFiler(nil, nil))
	for _, kind := range []sidecar.SidecarActionKind{sidecar.SidecarActionForward, sidecar.SidecarActionAccessRequest} {
		if lookups[kind] == nil {
			t.Fatalf("kind %d is refused before its use", kind)
		}
	}
	// an action that is no access request proves nothing of one
	if outcome, err := lookups[sidecar.SidecarActionAccessRequest](t.Context(), []byte("no action"), nil); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("a foreign action's outcome is %+v, %v", outcome, err)
	}
	remove()
	if len(lookups) != 0 {
		t.Fatalf("a closed network still settles %d kinds", len(lookups))
	}
}

// A network whose team directory's host panics says so and runs on: the daemon, its bridge and its other networks do
// not end with it.
func TestDirectoryHostThatPanicsLeavesTheDaemon(t *testing.T) {
	saved := urDaemonEvsClient
	defer func() { urDaemonEvsClient = saved }()
	urDaemonEvsClient = func(running *sidecar.Sidecar) (*sidecar.EvsClient, error) {
		panic("a directory no host reads")
	}
	log := &testNetworkLog{Logger: sidecar.NewNoopLogger()}
	followUrDirectory(t.Context(), nil, nil, nil, nil, log)
	if len(log.warnings) != 1 || !strings.Contains(log.warnings[0], "hosts no team directory") ||
		!strings.Contains(log.warnings[0], "a directory no host reads") {
		t.Fatalf("the daemon says %q", log.warnings)
	}
}
