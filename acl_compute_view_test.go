//go:build !ios_extension && !sidecar_http && !js

package sidecar

// CACL-M12-03: ComputePolicyView (DESIGN-COMPUTE §16.4, §16.5): §16.5's defaults where a network has no block or its
// block leaves a key out, each key as a block sets it, the network's floor and providers in ComputeModelGate, and a
// device that has not read its head answering ErrComputePolicyUnread rather than the defaults. Synthetic values only.

import (
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// With no block, and with a block naming nothing, every read is §16.5's default.
func TestComputePolicyViewDefaults(t *testing.T) {
	for name, view := range map[string]*ComputePolicyView{
		"no block":    NewComputePolicyView(nil, true),
		"empty block": NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {}}`), true),
	} {
		if view.ModelEgressPolicy() != AclComputeModelEgressAny {
			t.Errorf("%s: default model egress policy %s", name, view.ModelEgressPolicy())
		}
		models := view.NetworkModels()
		if models.Floor != ComputeLabelNone || !slices.Equal(models.Providers, []string{"*"}) {
			t.Errorf("%s: the models %+v", name, models)
		}
		if view.EnclaveFloor() != ComputeLabelAp || view.EnclaveShapes() != nil || !view.AllowsEnclaveShape("gpu-1") {
			t.Errorf("%s: the enclaves", name)
		}
		if search := view.Search(); !search.Enabled || search.Modes != nil || search.DayMax != 0 || !view.AllowsSearchMode("advanced") {
			t.Errorf("%s: search %+v", name, search)
		}
		for _, route := range []*ComputeRoutePolicy{view.Fetch(), view.Calendar(), view.Git(), &view.Connect().ComputeRoutePolicy} {
			if !route.Enabled || route.Egress != AclComputeEgressAuto || route.Exit != "" {
				t.Errorf("%s: a route %+v", name, route)
			}
		}
		if connect := view.Connect(); connect.Services != nil || !connect.Generic || !connect.Custom || !view.AllowsService("notes") {
			t.Errorf("%s: connect %+v", name, connect)
		}
		if support := view.Support(); support.Egress != "on" || !support.Agents || !support.Logs || support.Indexer != nil {
			t.Errorf("%s: support %+v", name, support)
		}
		if !slices.Equal(view.ApprovalsAuto(), []SidecarActionKind{23, 24, 25, 26, 27}) || !view.ApprovalAutoAllowed(SidecarActionSupportSend) {
			t.Errorf("%s: approvals %v", name, view.ApprovalsAuto())
		}
		if len(view.Disclosures()) != 0 || len(view.Budgets()) != 0 {
			t.Errorf("%s: disclosures or budgets", name)
		}
		if share := view.MemberShare(); !share.Auto {
			t.Errorf("%s: the share %+v", name, share)
		}
	}
}

// A full block reads as written, each narrowing kept.
func TestComputePolicyViewReadsTheBlock(t *testing.T) {
	view := NewComputePolicyView(testComputeBlockParsed(t, testComputeBlockFull), true)
	if models := view.NetworkModels(); models.Floor != ComputeLabelAp || !slices.Equal(models.Providers, []string{"engy", "chutes"}) {
		t.Errorf("the models %+v", models)
	}
	if view.EnclaveFloor() != ComputeLabelA1 || view.AllowsEnclaveShape("gpu-1") || !view.AllowsEnclaveShape("cpu-2") {
		t.Error("the enclaves")
	}
	if !view.AllowsSearchMode("fast") || view.AllowsSearchMode("advanced") || view.Search().DayMax != 2000 {
		t.Errorf("search %+v", view.Search())
	}
	if fetch := view.Fetch(); fetch.Egress != AclComputeEgressExits || fetch.Exit != "tag:exit" {
		t.Errorf("fetch %+v", fetch)
	}
	if git := view.Git(); git.Enabled || git.Egress != AclComputeEgressDirect {
		t.Errorf("git: %+v", git)
	}
	if calendar := view.Calendar(); calendar.Enabled || calendar.Egress != AclComputeEgressDirect {
		t.Errorf("calendar %+v", calendar)
	}
	if connect := view.Connect(); connect.Generic || !view.AllowsService("google-calendar") || view.AllowsService("notes") {
		t.Errorf("connect %+v", connect)
	}
	if support := view.Support(); support.Egress != "persons" || support.Logs {
		t.Errorf("support %+v", support)
	}
	if view.ApprovalAutoAllowed(SidecarActionTaintedSend) || len(view.ApprovalsAuto()) != 0 {
		t.Errorf("approvals %v", view.ApprovalsAuto())
	}
	if statement, ok := view.Disclosure("inference:engy"); !ok || statement != "c3RhdGVtZW50" {
		t.Errorf("the disclosure %q", statement)
	}
	if share := view.MemberShare(); share.Auto || share.Fraction != 0.25 {
		t.Errorf("the share %+v", share)
	}
	if !view.FeatureOn() || len(view.Budgets()) != 2 {
		t.Error("the feature or budgets")
	}
}

// The engines a network leaves on, nil for every one (decision 1498), beside its modes; the view gives a copy.
func TestComputePolicyViewSearchEngines(t *testing.T) {
	if engines := NewComputePolicyView(testComputeBlockParsed(t, testComputeBlockFull), true).Search().Engines; engines != nil {
		t.Errorf("a block that names none: %v", engines)
	}
	view := NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {"search": {"engines": ["parallel"]}}}`), true)
	view.Search().Engines[0] = "brave"
	if search := view.Search(); !search.Enabled || !slices.Equal(search.Engines, []string{"parallel"}) || search.Modes != nil {
		t.Errorf("search %+v", search)
	}
}

// Every kind reads the same boolean. Eligibility for channel 4 is a separate, narrower decision.
func TestComputePolicyApprovalSwitchAndEligibility(t *testing.T) {
	for _, c := range []struct {
		source string
		want   bool
	}{
		{source: `{}`, want: true},
		{source: `{"compute": {}}`, want: true},
		{source: `{"compute": {"approvals": {"auto": true}}}`, want: true},
		{source: `{"compute": {"approvals": {"auto": false}}}`},
	} {
		local, err := CompileAclLocal(testComputeBlockInput(newTestComputeBlockWorld(t, c.source)))
		if err != nil {
			t.Fatal(err)
		}
		view := NewComputePolicyView(local.Compute, true)
		for kind := SidecarActionKind(1); kind <= SidecarActionSupportSend; kind += 1 {
			if view.ApprovalAutoAllowed(kind) != c.want {
				t.Errorf("%s: switch for kind %d, want %t", c.source, kind, c.want)
			}
			if ApprovalAutoAllowed(view, local, kind, nil) != (c.want && kind >= SidecarActionFetchUnlistedUrl) {
				t.Errorf("%s: eligibility for kind %d", c.source, kind)
			}
		}
		if kinds := view.ApprovalsAuto(); c.want {
			if !slices.Equal(kinds, []SidecarActionKind{23, 24, 25, 26, 27}) {
				t.Fatalf("%s: eligible kinds %v", c.source, kinds)
			}
			kinds[0] = SidecarActionEnclaveDelete
			if ApprovalAutoAllowed(view, local, kinds[0], nil) {
				t.Error("modifying the returned kinds changed eligibility")
			}
		} else if len(kinds) != 0 || ApprovalAutoAllowed(NewComputePolicyView(nil, true), local, SidecarActionFetchUnlistedUrl, nil) {
			t.Error("an explicit false became allowed")
		}
	}

	world := newTestComputeBlockWorld(t, `{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`)
	local, err := CompileAclLocal(testComputeBlockInput(world))
	if err != nil {
		t.Fatal(err)
	}
	view := NewComputePolicyView(local.Compute, true)
	kind := SidecarActionFetchUnlistedUrl
	if ApprovalAutoAllowed(view, local, kind, world.documentRuleId(t, "request", 0).Bytes()) ||
		ApprovalAutoAllowed(view, local, kind, world.id("unknown").Bytes()) ||
		ApprovalAutoAllowed(nil, local, kind, nil) || ApprovalAutoAllowed(view, nil, kind, nil) ||
		ApprovalAutoAllowed(view, &AclLocalPolicy{}, kind, nil) {
		t.Error("a requests rule or unread policy allowed automatic approval")
	}
	for _, legacy := range []*AclComputeApprovals{
		{},
		{Auto: []SidecarActionKind{}},
		{Auto: []SidecarActionKind{kind}},
		{AutoAllowed: true, Auto: []SidecarActionKind{}},
		{AutoAllowed: true, Auto: []SidecarActionKind{kind}},
	} {
		old := NewComputePolicyView(&AclComputeBlock{Approvals: legacy}, true)
		if old.ApprovalAutoAllowed(kind) || len(old.ApprovalsAuto()) != 0 || ApprovalAutoAllowed(old, local, kind, nil) {
			t.Errorf("legacy or mixed approvals %+v allowed automatic approval", legacy)
		}
	}
}

// Follow signed bases through the daemon and spend a signed channel-4 decision under each installed policy.
func TestSidecarApprovalSwitchAtVerifiedHead(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	settings := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureComputePolicy)}
	head, err := NewConfigHead(map[string][]byte{
		ConfigHeadGenesisPath:         net.signedGenesis,
		ConfigHeadServiceSettingsPath: net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings),
	})
	if err != nil {
		t.Fatal(err)
	}
	heads := &testSupportNetworkHead{}
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	acl := &AclFollower{
		args:           &AclFollowerArgs{Source: client, Heads: heads, Engine: NewAclEngine(net.owner.sidecarId, nil, nil, nil)},
		ctx:            t.Context(),
		settings:       DefaultAclSettings(),
		log:            NewNoopLogger(),
		localInstalled: NewMonitorValue[*AclLocalPolicy](nil),
		keyWaits:       NewMonitorValue(false),
	}
	core := newSidecarBase(nil, validSidecarSettings())
	follower := &SidecarConfigFollower{
		sidecar: core, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, aclFollower: acl, aclEngine: acl.args.Engine,
	}
	core.configFollower.Store(follower)
	if states, err := follower.ApprovalStates(&ConfigClient{}); !errors.Is(err, ErrApprovalNoState) || states != nil {
		t.Fatalf("approval states for another client: %v, %v", states, err)
	}
	client.startFork.Store(&ConfigForkError{N: net.n})
	if states, err := follower.ApprovalStates(client); !errors.Is(err, ErrApprovalNoState) || states != nil {
		t.Fatalf("approval states for a forked client: %v, %v", states, err)
	}
	client.startFork.Store(nil)
	safety := (&SafetyComponent{sidecar: core}).AutoSources().Policy
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	env.sources.Policy = safety
	kind := SidecarActionFetchUnlistedUrl
	fetch := testComputeStored(t, kind)
	// A transition must stop the previously spendable automatic decision immediately. The signed decision
	// of the person's other device still spends under the new rows while their local detail is missing.
	requirePerson := func(name string, automatic *StoredApprovalDecision) {
		t.Helper()
		states, err := follower.ApprovalStates(client)
		if err != nil {
			t.Fatal(err)
		}
		input := &SpendInput{Action: fetch, Spender: net.owner.sidecarId, Now: time.UnixMilli(net.timeMs)}
		testSpendExpect(t, name, Spendable(automatic, input, states, nil), SpendRefusalEvidence)
		body := testSpendDecisionBody(fetch, NewId(), net.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			net.owner.sidecarId, client.State().Pin(), net.timeMs+testConfigHourMs)
		person := testSpendParse(t, testSpendSignedBy(t, phone.sidecarId, phone.key, body))
		testSpendExpect(t, name, Spendable(person, input, states, nil), "")
	}
	// whether the person's unlock of this computer counts, which the document alone says
	requireUnlock := func(name string, want bool) {
		t.Helper()
		states, err := follower.ApprovalStates(client)
		if err != nil {
			t.Fatal(err)
		}
		if admits := states.(SpendUnlockState).EvidenceAdmitsUnlock(fetch); admits != want {
			t.Errorf("%s: an unlock counts: %t, want %t", name, admits, want)
		}
	}
	var previousAllow *StoredApprovalDecision
	for _, step := range []struct {
		policy string
		record string
		want   bool
	}{
		{want: true},
		{record: `{"compute":{"approvals":{"auto":false}}}`},
		{record: `{"compute":{"approvals":{"auto":true}}}`, want: true},
		{policy: `{"evidenceDefault":["device"]}`},
		{policy: `{"evidenceDefault":["device","presence","harness"],"compute":{}}`},
		{policy: `{"evidenceDefault":["device"],"compute":{"approvals":{"auto":true}}}`, want: true},
		{policy: `{"compute":{"approvals":{"auto":false}}}`},
	} {
		for _, file := range []struct{ path, source string }{
			{path: ConfigHeadComputePath, source: step.record},
			{path: ConfigHeadPolicyPath, source: step.policy},
		} {
			var data []byte
			if file.source != "" {
				data = []byte(file.source)
			}
			head, err = head.WithFile(file.path, data)
			if err != nil {
				t.Fatal(err)
			}
		}
		records := []ConfigFoldRecord{}
		for n := head.FoldedThrough() + 1; n <= net.n; n += 1 {
			records = append(records, testConfigRecordAt(net.entries, n))
		}
		head, err = head.WithFold(records, net.n)
		if err != nil {
			t.Fatal(err)
		}
		state := net.log.State()
		version := state.Base().GetConfigVersion() + 1
		*heads = testSupportNetworkHead{version: version, head: head}
		digest, err := heads.digest()
		if err != nil {
			t.Fatal(err)
		}
		fold, err := net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: net.n})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := CompileProjectionRows(head, fold)
		if err != nil {
			t.Fatal(err)
		}
		entry := net.editedBase(net.baseOverRows(net.owner, rows, net.n, version, state.threshold), func(header *bridge.ProjectionHeader) {
			header.ConfigHeadSha256 = digest[:]
		})
		net.source.settings[digest] = settings
		if verdict := net.push(entry); !verdict.Accepted() {
			t.Fatalf("config %d: %v", version, verdict.Refusal)
		}
		if allowed, err := core.ApprovalAutoAllowed(kind, fetch.Action); allowed || err == nil || safety.ApprovalAutoAllowed(kind) {
			t.Errorf("config %d used the previous policy before installation", version)
		}
		if previousAllow != nil && !step.want {
			requirePerson("a deny has replaced the installed allow", previousAllow)
		}
		local, protected, err := acl.compileLocal(digest)
		if err != nil {
			t.Fatal(err)
		}
		acl.local.Store(&aclFollowerLocal{headSha256: digest, local: local, head: protected})
		if previousAllow != nil && !step.want {
			requirePerson("a deny has compiled but has yet to install", previousAllow)
		}
		if step.policy != "" {
			requireUnlock(step.policy+" has compiled but has yet to install", local.EvidenceAdmitsUnlock(nil))
		}
		if !acl.installWithLock(client.State()) {
			t.Fatalf("config %d did not install", version)
		}
		if allowed, err := core.ApprovalAutoAllowed(kind, fetch.Action); err != nil || allowed != step.want {
			t.Errorf("config %d: allowed %t, %v, want %t", version, allowed, err, step.want)
		}
		if allowed, err := safety.EvidenceAdmitsAuto(fetch.Action); err != nil || allowed != step.want || safety.ApprovalAutoAllowed(kind) != step.want {
			t.Errorf("config %d: safety allowed %t, %v, want %t", version, allowed, err, step.want)
		}
		if allowed, _ := core.ApprovalAutoAllowed(SidecarActionServiceWrite, fetch.Action); allowed || safety.ApprovalAutoAllowed(SidecarActionEnclaveDelete) {
			t.Errorf("config %d: a mismatched or ineligible kind passed", version)
		}
		governed := &protocol.CanonicalAction{Kind: uint32(kind), RuleId: NewId().Bytes()}
		if allowed, _ := safety.EvidenceAdmitsAuto(governed); allowed {
			t.Errorf("config %d: safety allowed a requests rule", version)
		}
		if step.policy != "" {
			env.sources.Mode = &testSafetyMode{acknowledged: true}
			if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonRule {
				t.Errorf("config %d: the person's ask was ignored: %+v", version, verdict)
			}
			env.sources.Mode = &testSafetyMode{auto: true}
			if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonNotAcknowledged {
				t.Errorf("config %d: no acknowledgment: %+v", version, verdict)
			}
			env.sources.Mode = &testSafetyMode{auto: true, acknowledged: true}
			want := SafetyVerdictAsk
			if step.want {
				want = SafetyVerdictAllow
			}
			if verdict := env.decide(); verdict.Verdict != want {
				t.Errorf("config %d: verdict %+v, want %v", version, verdict, want)
			}
		}
		states, err := follower.ApprovalStates(client)
		if err != nil {
			t.Fatal(err)
		}
		body := testAutoDecisionBody(fetch, NewId(), net.owner.memberId, net.owner.sidecarId, client.State().Pin(), net.timeMs+testConfigHourMs)
		decision := testSpendParse(t, testSpendSignedBy(t, net.owner.sidecarId, net.owner.key, body))
		input := &SpendInput{Action: fetch, Spender: net.owner.sidecarId, Now: time.UnixMilli(net.timeMs)}
		var want SpendRefusalCode
		if !step.want {
			want = SpendRefusalEvidence
		}
		testSpendExpect(t, step.policy+step.record, Spendable(decision, input, states, nil), want)
		if step.want {
			previousAllow = decision
			other := *local
			acl.localInstalled.Set(&other)
			requirePerson("a distinct local policy with the same values", decision)
			acl.localInstalled.Set(local)
		} else {
			if previousAllow != nil {
				requirePerson("the deny is installed", previousAllow)
			}
			previousAllow = nil
		}
	}
	// a device that joins leaves the document as it is, so the unlock counts before the engine has installed the entry
	requireUnlock("the document is installed", true)
	net.admitDevice(net.owner, net.device("owner laptop", net.ownerMemberId), 0)
	if follower.approvalPolicyCurrent(client.State(), follower.AclLocal()) {
		t.Fatal("the entry is installed already")
	}
	requireUnlock("a device joined", true)
}

// The network's floor and providers reach ComputeModelGate through the view: below the floor or outside the providers
// refused by its rule, a local model passing both (CO-9).
func TestComputeModelGateNetworkFloorAndProviders(t *testing.T) {
	view := NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {"assurance_floor": "A1", "providers": ["chutes"]}}`), true)
	gate := NewComputeModelGate(view.NetworkModels(), nil, nil)
	refusedBy := func(name string, label ComputeLabel) ComputeModelRule {
		var refused *ComputeModelRefusedError
		if err := gate.Allows(name, label); errors.As(err, &refused) {
			return refused.Rule
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return ""
	}
	for _, item := range []struct {
		name  string
		label ComputeLabel
		rule  ComputeModelRule
	}{
		{name: "chutes-qwen3.8-27b-tee-high", label: ComputeLabelA1},
		{name: "chutes-qwen3.8-27b-tee-high", label: ComputeLabelA2},
		{name: "chutes-kimi-k3-tee-high", label: ComputeLabelAp, rule: ComputeModelRuleFloor},
		{name: "engy-glm-5.2-high", label: ComputeLabelA1, rule: ComputeModelRuleProvider},
		{name: "engy-glm-5.2-high", label: ComputeLabelNone, rule: ComputeModelRuleFloor},
		{name: "local-gemma-4-e4b-off", label: ComputeLabelLocal},
	} {
		if rule := refusedBy(item.name, item.label); rule != item.rule {
			t.Errorf("%s at %s refused by %q, want %q", item.name, item.label, rule, item.rule)
		}
	}
	// the defaults admit every label and provider (CO-18)
	open := NewComputeModelGate(NewComputePolicyView(nil, true).NetworkModels(), nil, nil)
	if err := open.Allows("engy-glm-5.2-high", ComputeLabelNone); err != nil {
		t.Errorf("the defaults refused a none model: %v", err)
	}
}

// A device that has read no head answers ErrComputePolicyUnread, and the router's source with it, never the defaults.
func TestComputePolicyUnreadFailsClosed(t *testing.T) {
	sidecar, _, _ := newIdentityTestSidecar(t)
	if _, err := sidecar.ComputePolicy(); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("a sidecar with no follower: %v", err)
	}
	source := &sidecarComputeBlockSource{sidecar: sidecar}
	if models, err := source.ComputeNetworkModels(t.Context()); !errors.Is(err, ErrComputePolicyUnread) || models != nil {
		t.Errorf("the router's source: %v, %v", models, err)
	}
	if !slices.ContainsFunc(inferCheckSourcesRegistrations, func(registration *inferCheckSourcesRegistration) bool {
		return registration.name == "cacl-compute-block"
	}) {
		t.Error("the compute block is not among the router's sources")
	}
}

// A model: grant never passes the floor (R1-56): a glob naming SayGM's -tee names grants them by their name, while the
// network's floor of AP refuses them at their label, none, in ComputeModelGate, which holds every remote call apart.
func TestAclComputeModelGrantNeverPassesTheFloor(t *testing.T) {
	world := newAclCompileWorld("glob floor")
	owner := world.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := world.device("laptop", owner)
	world.setPolicy(t, `{"grants": [{"src": ["autogroup:member"], "dst": ["model:*-tee-*"], "allow": ["infer"]}], "compute": {"assurance_floor": "AP"}}`)
	input := world.input()
	input.AuthFeatures = AuthFeatureComputePolicy
	rows, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewAclState(rows, world.view())
	if err != nil {
		t.Fatal(err)
	}
	name := "saygm-llama-4-tee-high"
	if decision := state.ComputeAllows(AclSidecarSubject(laptop), AclComputeTarget{Model: name}, protocol.AclAction_ACL_ACTION_INFER, aclTestNow); !decision.Allowed {
		t.Fatalf("the glob does not grant %s", name)
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	gate := NewComputeModelGate(NewComputePolicyView(local.Compute, true).NetworkModels(), nil, nil)
	var refused *ComputeModelRefusedError
	if err := gate.Allows(name, ComputeLabelNone); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleFloor {
		t.Errorf("the floor let %s's grant through: %v", name, err)
	}
	if err := gate.Allows("chutes-qwen3.8-27b-tee-high", ComputeLabelA1); err != nil {
		t.Errorf("a TEE model above the floor: %v", err)
	}
}

// The network's compiled local policy narrows every kind of person-selected route without changing broker rows.
func TestModelEgressTeamNarrows(t *testing.T) {
	want := map[AclComputeModelEgress][]ModelEgress{
		AclComputeModelEgressAny:    {ModelEgressDevice, ModelEgressAuto, "auto:us", "exit:studio", "enclave:mine"},
		AclComputeModelEgressExits:  {"exit:studio"},
		AclComputeModelEgressAuto:   {ModelEgressAuto, "auto:us"},
		AclComputeModelEgressDevice: {ModelEgressDevice},
	}
	plain, err := CompileAcl(testComputeBlockInput(newTestComputeBlockWorld(t, `{"compute":{}}`)))
	if err != nil {
		t.Fatal(err)
	}
	for policy, allowed := range want {
		input := testComputeBlockInput(newTestComputeBlockWorld(t, `{"compute":{"egress":"`+string(policy)+`"}}`))
		local, err := CompileAclLocal(input)
		if err != nil {
			t.Fatal(err)
		}
		view := NewComputePolicyView(local.Compute, true)
		if view.ModelEgressPolicy() != policy {
			t.Errorf("local policy %s, want %s", view.ModelEgressPolicy(), policy)
		}
		for _, choice := range want[AclComputeModelEgressAny] {
			if view.ModelEgressPolicy().allows(choice) != slices.Contains(allowed, choice) {
				t.Errorf("policy %s gives the wrong result for %s", policy, choice)
			}
		}
		published, err := CompileAcl(input)
		if err != nil || !proto.Equal(published.GetComputeRows(), plain.GetComputeRows()) {
			t.Errorf("policy %s changed broker-facing rows: %v, %v", policy, published, err)
		}
	}
}
