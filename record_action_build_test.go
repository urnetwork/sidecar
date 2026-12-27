// MCP-M3-02's builder and kind table (record_action_build.go, record_action_kinds.go): a field outside a kind's row
// refused, a required one missing refused, templates matched field by field with recipients a subset, an agent only
// raising risk, every server path held to its column, and the descriptor lint that keeps the table and record.proto
// in step. The kinds QD-740 opened build here too: a publish, a listen and an expose at version 1 with no local port,
// weight or ALPN, a listen naming its socket by grant_dst alone (QD-772), and a forward at version 4 with its port
// sealed. QD-799's egress_change builds with its subject, mode and exits, and every parser holds its exits' shape.
// mail_send's template (owner decision 613, QD-1071) names its alias and its allowed set, the same set in any order
// one action, and leaves the body hash and preview empty, each use to a subset from its alias falling inside it.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sidecar a test's forward dials, as grant_dst names it.
const testActionTargetDst = "sidecar:5152535455565758595a5b5c5d5e5f60"

// The network a test's actions are filed in, which their details are sealed to (QD-771).
func testActionDetailNetworkId() Id {
	return testConfigId("network")
}

// The key generation a test's details are sealed under.
const testActionDetailGeneration = 3

// The AEAD nonce a test seals a detail with, fixed so a vector's bytes hold.
func testActionDetailRandom() *bytes.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{0x24}, 24))
}

// detail sealed for clear's sealed_detail as a daemon seals it (NewSealedCanonicalAction), under the test key and a
// fixed nonce: bound to clear's own fields as the builder stores them, sealed_detail left out and the version fixed,
// in the test's network (CanonicalActionDetailSealContext). Sealed for any action, one the builder refuses included,
// so a test of a parser's refusal carries a detail of the same form.
func testSealActionDetail(clear *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail) []byte {
	clearBytes, err := canonicalActionClearBytes(clear)
	if err != nil {
		panic(err)
	}
	sealContext, err := CanonicalActionDetailSealContext(testActionDetailNetworkId(), clearBytes)
	if err != nil {
		panic(err)
	}
	sealed, err := SealConfigBody(testConfigSealKey(testActionDetailGeneration), sealContext, detail, testActionDetailRandom())
	if err != nil {
		panic(err)
	}
	return sealed
}

// action with detail sealed into its sealed_detail (testSealActionDetail), in place, answering action.
func testWithSealedDetail(action *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail) *protocol.CanonicalAction {
	action.SealedDetail = testSealActionDetail(action, detail)
	return action
}

// What the test's forward seals: its target's port, and the port's text in §8.4's grammar.
func testForwardDetail() *protocol.CanonicalActionDetail {
	return &protocol.CanonicalActionDetail{TargetPort: 8443, GrantDst: []string{testActionTargetDst + ":tcp:8443"}}
}

// One full action of each kind the builder takes, as a daemon fills them: synthetic values only.
func testBuildableActions() map[string]*protocol.CanonicalAction {
	repoId := bytes.Repeat([]byte{0x41}, 16)
	ruleId := bytes.Repeat([]byte{0x46}, 16)
	subject := bytes.Repeat([]byte{0x47}, 16)
	return map[string]*protocol.CanonicalAction{
		"tls_publish": {
			Kind:           uint32(SidecarActionPublish),
			Host:           "blog.example",
			Port:           443,
			Audience:       uint32(protocol.AclAudience_ACL_AUDIENCE_LINK),
			AppMode:        uint32(protocol.AclAppMode_ACL_APP_MODE_RAW),
			ExpiresMillis:  1762387200000,
			GrantDst:       []string{"dns:blog.example"},
			GrantAllow:     []string{"publish"},
			RuleId:         ruleId,
			Subject:        subject,
			LinkSpkiSha256: bytes.Repeat([]byte{0x48}, 32),
		},
		"socket_listen": {
			Kind:          uint32(SidecarActionListen),
			ExpiresMillis: 1762387200000,
			GrantDst:      []string{"sock:tls/443/blog"},
			GrantAllow:    []string{"listen"},
			RuleId:        ruleId,
			Subject:       subject,
		},
		"bridge_forward": testWithSealedDetail(&protocol.CanonicalAction{
			Kind:          uint32(SidecarActionForward),
			ExpiresMillis: 1762387200000,
			GrantDst:      []string{testActionTargetDst},
			GrantAllow:    []string{"dial"},
			RuleId:        ruleId,
			Subject:       subject,
		}, testForwardDetail()),
		"bridge_expose": {
			Kind:            uint32(SidecarActionExpose),
			ExpiresMillis:   1762387200000,
			Cidrs:           []string{"192.0.2.0/24"},
			TargetSidecarId: bytes.Repeat([]byte{0x49}, 16),
			TargetPort:      8080,
		},
		"mail_send": {
			Kind:       uint32(SidecarActionMail),
			Recipients: []string{"alice@example.com", "bob@example.net"},
			BodySha256: bytes.Repeat([]byte{0x42}, 32),
			Preview:    "the quarterly numbers, as attached",
			Alias:      "ops",
		},
		"alias_create": {
			Kind:       uint32(SidecarActionAliasCreate),
			Alias:      "billing",
			AliasGroup: "finance",
		},
		"alias_delete": {
			Kind:        uint32(SidecarActionAliasDelete),
			Alias:       "billing",
			RepoId:      repoId,
			Path:        "addr/billing",
			BaseVersion: 4,
		},
		"agent_config_write": {
			Kind:          uint32(SidecarActionAgentConfigWrite),
			RepoId:        repoId,
			Path:          "CLAUDE.md",
			ContentSha256: bytes.Repeat([]byte{0x43}, 32),
			BaseVersion:   7,
		},
		"agent_config_delete": {
			Kind:        uint32(SidecarActionAgentConfigDelete),
			RepoId:      repoId,
			Path:        ".mcp.json",
			BaseVersion: 2,
		},
		"dns_set": {
			Kind:          uint32(SidecarActionDnsSet),
			ExpiresMillis: 1762387200000,
			DnsName:       "www",
			DnsType:       "A",
			DnsValue:      "192.0.2.10",
			DnsTtl:        300,
		},
		"dns_delete": {
			Kind:    uint32(SidecarActionDnsDelete),
			DnsName: "old",
			DnsType: "AAAA",
		},
		"restore": {
			Kind:             uint32(SidecarActionRestore),
			RestoreRunId:     bytes.Repeat([]byte{0x44}, 16),
			RestorePaths:     []string{"scripts/deploy.sh"},
			RestorePreviewId: bytes.Repeat([]byte{0x45}, 32),
		},
		"mail_tls_unauthenticated": {
			Kind:          uint32(SidecarActionMailTlsUnauthenticated),
			Host:          "mail.example",
			ExpiresMillis: 1762387200000,
		},
		"egress_change": {
			Kind:       uint32(SidecarActionEgressChange),
			Subject:    subject,
			EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS),
			GrantDst:   []string{"sidecar:4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "sidecar:4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b"},
		},
	}
}

// Builds one action, which must take.
func buildTestAction(t *testing.T, action *protocol.CanonicalAction) *StoredCanonicalAction {
	t.Helper()
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// Every buildable kind builds at its row's version, 1 but for a forward's sealed grant at 4, its bytes parse as the
// verifiers take them, and the caller's message is left as it was.
func TestEveryBuildableKindBuilds(t *testing.T) {
	for name, action := range testBuildableActions() {
		before := proto.Clone(action)
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := uint32(1)
		if name == "bridge_forward" {
			want = canonicalActionVersionSealedGrant
		}
		if stored.Action.GetVersion() != want {
			t.Errorf("%s: version %d", name, stored.Action.GetVersion())
		}
		if _, err := ParseStoredCanonicalAction(stored.Bytes); err != nil {
			t.Errorf("%s: the stored bytes do not parse: %v", name, err)
		}
		if !proto.Equal(before, action) {
			t.Errorf("%s: the builder changed the caller's message", name)
		}
		again := buildTestAction(t, action)
		if !bytes.Equal(again.Bytes, stored.Bytes) {
			t.Errorf("%s: two builds differ", name)
		}
	}
}

func TestFieldOutsideKindRefused(t *testing.T) {
	for name, action := range testBuildableActions() {
		row, _ := CanonicalActionFields(SidecarActionKind(action.GetKind()))
		message := action.ProtoReflect()
		fields := message.Descriptor().Fields()
		for i := 0; i < fields.Len(); i += 1 {
			field := fields.Get(i)
			// a publish's version-6 and version-7 fields are its row's, at the version the builder picks for them
			// (TestTlsSignIn*, TestTlsRefile*)
			if row.allows(field.Number(), row.Versions[0]) || slices.Contains(row.Version6, field.Number()) ||
				slices.Contains(row.Version7, field.Number()) {
				continue
			}
			widened := proto.Clone(action).(*protocol.CanonicalAction)
			value := widened.ProtoReflect().NewField(field)
			switch {
			case field.IsList() && field.Kind() == protoreflect.MessageKind:
				// a version-5 list of messages (DESIGN-COMPUTE §16.3): one empty element
				value.List().Append(value.List().NewElement())
			case field.IsList():
				value.List().Append(protoreflect.ValueOfString("synthetic"))
			case field.Kind() == protoreflect.MessageKind:
				// a version-5 message (DESIGN-COMPUTE §16.3), set empty, which is set all the same
			case field.Kind() == protoreflect.StringKind:
				value = protoreflect.ValueOfString("synthetic")
			case field.Kind() == protoreflect.BytesKind:
				value = protoreflect.ValueOfBytes(bytes.Repeat([]byte{0x01}, 16))
			case field.Kind() == protoreflect.BoolKind:
				value = protoreflect.ValueOfBool(true)
			case field.Kind() == protoreflect.Int32Kind:
				value = protoreflect.ValueOfInt32(1)
			case field.Kind() == protoreflect.Int64Kind:
				value = protoreflect.ValueOfInt64(1)
			case field.Kind() == protoreflect.Uint64Kind:
				value = protoreflect.ValueOfUint64(1)
			default:
				value = protoreflect.ValueOfUint32(1)
			}
			widened.ProtoReflect().Set(field, value)
			if _, err := NewCanonicalAction(widened); !errors.Is(err, ErrCanonicalActionInvalid) &&
				!errors.Is(err, ErrCanonicalActionVersionUnknown) {
				t.Errorf("%s with field %d answered %v", name, field.Number(), err)
			}
		}
	}
}

func TestRequiredFieldMissingRefused(t *testing.T) {
	for name, action := range testBuildableActions() {
		row, _ := CanonicalActionFields(SidecarActionKind(action.GetKind()))
		for _, number := range row.Required {
			missing := proto.Clone(action).(*protocol.CanonicalAction)
			missing.ProtoReflect().Clear(missing.ProtoReflect().Descriptor().Fields().ByNumber(number))
			if _, err := NewCanonicalAction(missing); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("%s without field %d answered %v", name, number, err)
			}
			// a template may leave it empty: an empty field matches anything, unless the row has a template fill it; a
			// template leaves its row's TemplateEmpty empty too (TestMailTemplateHeldToItsRow)
			missing.Scope = true
			for _, empty := range row.TemplateEmpty {
				missing.ProtoReflect().Clear(missing.ProtoReflect().Descriptor().Fields().ByNumber(empty))
			}
			_, err := NewCanonicalAction(missing)
			if slices.Contains(row.TemplateRequired, number) {
				if !errors.Is(err, ErrCanonicalActionInvalid) {
					t.Errorf("%s template without field %d answered %v", name, number, err)
				}
			} else if err != nil {
				t.Errorf("%s template without field %d: %v", name, number, err)
			}
		}
	}
}

// QD-729's row: mail_tls_unauthenticated's host is the recipient domain in its one form, so a trailing dot, a
// capital, or anything that is not dot-separated LDH labels is refused rather than folded; the expiry is optional; a
// template names its domain too, so none matches every domain; and no server path takes the kind.
func TestTlsAllowanceHostIsHeldToItsForm(t *testing.T) {
	for _, host := range []string{
		"mail.example.", "Mail.example", "MAIL.EXAMPLE", "mail.Example", "mail..example", ".mail.example", "-mail.example",
		"mail-.example", "mail example", "mail.example/25", "user@mail.example", "mail.exämple", "mail.example\n", ".",
	} {
		action := &protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: host}
		if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("host %q answered %v", host, err)
		}
		action.Scope = true
		if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a template of host %q answered %v", host, err)
		}
	}
	for _, host := range []string{"mail.example", "example", "a-b.c1.example", "xn--mnchen-3ya.example"} {
		stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: host})
		if err != nil {
			t.Errorf("host %q: %v", host, err)
			continue
		}
		if stored.Action.GetHost() != host || stored.Action.GetExpiresMillis() != 0 || stored.Action.GetVersion() != 1 {
			t.Errorf("host %q built %+v", host, stored.Action)
		}
		if err := CheckCanonicalActionForServer(stored); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a server path took the allowance: %v", err)
		}
	}
	if _, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Scope: true}); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("a template of every domain answered %v", err)
	}
	// the error names no domain, since a log may carry it (I-13)
	_, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "Secret.example"})
	if err == nil || strings.Contains(strings.ToLower(err.Error()), "secret.example") {
		t.Errorf("the refusal: %v", err)
	}
	// two domains are two actions, and one domain's two expiries are two
	first := buildTestAction(t, &protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "mail.example"})
	other := buildTestAction(t, &protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "other.example"})
	ending := buildTestAction(t, &protocol.CanonicalAction{Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "mail.example", ExpiresMillis: 1762387200000})
	if bytes.Equal(first.Bytes, other.Bytes) || bytes.Equal(first.Bytes, ending.Bytes) {
		t.Error("two allowances share their bytes")
	}
}

// An egress change (QD-799) builds with its subject and mode, and under exits with its exits, and every parser holds
// its shape: a mode bridge.proto names, exits only under exits, sidecar:<id> entries or one tag:<id> alone, each id in
// lowercase hex and none twice, and egress_mode on no other kind. Its render names the mode beside its number and says
// what the route becomes, with no id in an error.
func TestEgressChangeHoldsItsShape(t *testing.T) {
	subject := bytes.Repeat([]byte{0x47}, 16)
	exitA := "sidecar:4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
	exitB := "sidecar:4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b"
	tag := "tag:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	egress := func(mode bridge.BridgeEgressMode, grantDst ...string) *protocol.CanonicalAction {
		return &protocol.CanonicalAction{Kind: uint32(SidecarActionEgressChange), Subject: subject, EgressMode: uint32(mode), GrantDst: grantDst}
	}
	required := func(action *protocol.CanonicalAction) *protocol.CanonicalAction {
		action.RequireDefaultEgress = true
		return action
	}
	for name, action := range map[string]*protocol.CanonicalAction{
		"auto":           egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO),
		"none":           egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE),
		"exits by id":    egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, exitA, exitB),
		"exits by a tag": egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, tag),
		// QD-1060: exits that require default egress
		"exits requiring default egress": required(egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, tag)),
	} {
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if stored.Action.GetVersion() != 1 || CheckCanonicalActionForServer(stored) == nil {
			t.Errorf("%s: version %d, or a server path took it", name, stored.Action.GetVersion())
		}
	}
	for name, action := range map[string]*protocol.CanonicalAction{
		"no mode":                 egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED),
		"a mode no proto names":   egress(bridge.BridgeEgressMode(7)),
		"auto naming an exit":     egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, exitA),
		"none naming a tag":       egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, tag),
		"exits naming none":       egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS),
		"a tag beside an id":      egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, exitA, tag),
		"two tags":                egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, tag, "tag:5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"),
		"an exit twice":           egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, exitA, exitA),
		"an exit in capitals":     egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, "sidecar:4A4A4A4A4A4A4A4A4A4A4A4A4A4A4A4A"),
		"a short exit":            egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, "sidecar:4a4a"),
		"an exit of another kind": egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, "client:4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"),
		"a short subject": {
			Kind: uint32(SidecarActionEgressChange), Subject: subject[:8], EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE),
		},
		"egress_mode on another kind": {Kind: uint32(SidecarActionDnsDelete), DnsName: "old", DnsType: "A", EgressMode: 1},
		// QD-1060: the requirement goes with exits, on an egress change alone
		"auto requiring default egress": required(egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO)),
		"none requiring default egress": required(egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE)),
		"the requirement on another kind": {Kind: uint32(SidecarActionDnsDelete), DnsName: "old", DnsType: "A",
			RequireDefaultEgress: true},
	} {
		if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: the builder answered %v", name, err)
		}
		action.Version = 1
		encoded, err := proto.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseStoredCanonicalAction(encoded)
		if !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: the parser answered %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "4a4a") || strings.Contains(err.Error(), "5a5a")) {
			t.Errorf("%s: the refusal names an id: %v", name, err)
		}
	}

	stored := buildTestAction(t, egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, exitA, exitB))
	approvalId := Id(bytes.Repeat([]byte{0x51}, 16))
	payloadSha256 := stored.PayloadSha256()
	actionId := stored.ActionId(approvalId)
	requestBytes, err := proto.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: stored.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(SidecarRiskNormal), RequesterSidecarId: subject, NotAfterMillis: 1762387200000, Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseStoredApprovalRequest(requestBytes)
	if err != nil {
		t.Fatal(err)
	}
	render := RenderApprovalRequest(request)
	fields := map[string]string{}
	for _, field := range render.Fields {
		fields[field.Name] = field.Value
	}
	wantMeaning := "Send sidecar 47474747474747474747474747474747's internet traffic only through " + exitA + ", " + exitB + ", and refuse it public egress"
	if render.KindName != "egress_change" || render.Meaning != wantMeaning || fields["egress_mode"] != "2 (exits)" ||
		fields["subject"] != hex.EncodeToString(subject) || fields["grant_dst"] != exitA+", "+exitB || !strings.Contains(render.Text(), wantMeaning) {
		t.Errorf("the render: %+v\n%s", render, render.Text())
	}

	// the requirement is its own clause, and its action is another action than the same exits without it
	requiring := buildTestAction(t, required(egress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, exitA, exitB)))
	if bytes.Equal(requiring.Bytes, stored.Bytes) {
		t.Fatal("the requirement left the action's bytes as they were")
	}
	wantRequired := wantMeaning + ", and require its devices to keep default egress on"
	if meaning := approvalRenderMeaning(requiring.Action); meaning != wantRequired {
		t.Errorf("the requirement renders as %q", meaning)
	}
}

// A kind with no row builds nothing, and neither does a publish, a listen, a forward, an expose or an egress change
// that fills none of its row.
func TestUnbuiltKindsRefused(t *testing.T) {
	for _, kind := range []SidecarActionKind{
		SidecarActionUnspecified, SidecarActionEgressChange, SidecarActionInvite, SidecarActionShare,
		SidecarActionPayment, SidecarActionPublish, SidecarActionListen, SidecarActionForward, SidecarActionExpose,
		SidecarActionKind(99),
	} {
		if _, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(kind)}); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("kind %d answered %v", kind, err)
		}
	}
	// access_request builds at its version 3, which approvers know since MCP-M6-01, and at no other; a build whose
	// approvers do not know it builds none
	action := &protocol.CanonicalAction{
		Kind:       uint32(SidecarActionAccessRequest),
		GrantDst:   []string{"sidecar:0102030405060708090a0b0c0d0e0f10"},
		GrantAllow: []string{"dial"},
	}
	stored, err := NewCanonicalAction(action)
	if err != nil || stored.Action.GetVersion() != 3 {
		t.Errorf("an access request answered %v", err)
	}
	if _, err := newCanonicalAction(action, func(version uint32) bool { return version == 1 || version == 4 }); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
		t.Errorf("an access request for approvers without version 3 answered %v", err)
	}
	atOne := proto.Clone(action).(*protocol.CanonicalAction)
	atOne.Version = 1
	if _, err := NewCanonicalAction(atOne); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("an access request at version 1 answered %v", err)
	}
}

// Versions a kind does not take, and fields at the wrong size, are refused.
func TestBuilderHoldsVersionsAndSizes(t *testing.T) {
	actions := testBuildableActions()
	wrongVersion := proto.Clone(actions["dns_set"]).(*protocol.CanonicalAction)
	wrongVersion.Version = 3
	if _, err := NewCanonicalAction(wrongVersion); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("dns_set at version 3 answered %v", err)
	}
	// format 2's versioning rides version 2, known from M10 (RECORD-M10-03), and the agent-config writes alone take it
	versioned := proto.Clone(actions["agent_config_write"]).(*protocol.CanonicalAction)
	versioned.Version = 2
	versioned.Versioning = 1
	if _, err := NewCanonicalAction(versioned); err != nil {
		t.Errorf("version 2 answered %v", err)
	}
	dnsVersioned := proto.Clone(actions["dns_set"]).(*protocol.CanonicalAction)
	dnsVersioned.Version = 2
	if _, err := NewCanonicalAction(dnsVersioned); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("dns_set at version 2 answered %v", err)
	}
	unversioned := proto.Clone(actions["agent_config_write"]).(*protocol.CanonicalAction)
	unversioned.Versioning = 1
	if _, err := NewCanonicalAction(unversioned); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("field 37 at version 1 answered %v", err)
	}
	short := proto.Clone(actions["mail_send"]).(*protocol.CanonicalAction)
	short.BodySha256 = short.BodySha256[:31]
	if _, err := NewCanonicalAction(short); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("a short body hash answered %v", err)
	}
	long := proto.Clone(actions["mail_send"]).(*protocol.CanonicalAction)
	long.Preview = string(bytes.Repeat([]byte{'p'}, DefaultCanonicalActionSettings().PreviewMaxByteCount+1))
	if _, err := NewCanonicalAction(long); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("a long preview answered %v", err)
	}
	empty := proto.Clone(actions["mail_send"]).(*protocol.CanonicalAction)
	empty.Recipients = append(empty.Recipients, "")
	if _, err := NewCanonicalAction(empty); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("an empty recipient answered %v", err)
	}
}

// A template of mail to three recipients matches a use to any of them, and nothing else.
func TestTemplateRecipientsSubset(t *testing.T) {
	template := proto.Clone(testBuildableActions()["mail_send"]).(*protocol.CanonicalAction)
	template.Scope = true
	template.Recipients = []string{"alice@example.com", "bob@example.net", "carol@example.org"}
	template.BodySha256 = nil
	template.Preview = ""
	storedTemplate := buildTestAction(t, template)
	use := proto.Clone(testBuildableActions()["mail_send"]).(*protocol.CanonicalAction)
	use.Recipients = []string{"carol@example.org", "alice@example.com"}
	if !ActionMatchesTemplate(storedTemplate, buildTestAction(t, use)) {
		t.Error("a use to a subset does not match")
	}
	use.Recipients = []string{"alice@example.com", "mallory@example.com"}
	if ActionMatchesTemplate(storedTemplate, buildTestAction(t, use)) {
		t.Error("a use to an outside recipient matches")
	}
}

func TestTemplateFieldMismatchRefused(t *testing.T) {
	template := proto.Clone(testBuildableActions()["dns_set"]).(*protocol.CanonicalAction)
	template.Scope = true
	template.DnsValue = ""
	template.ExpiresMillis = 0
	template.DnsTtl = 0
	storedTemplate := buildTestAction(t, template)
	use := proto.Clone(testBuildableActions()["dns_set"]).(*protocol.CanonicalAction)
	if !ActionMatchesTemplate(storedTemplate, buildTestAction(t, use)) {
		t.Error("a use within the template does not match")
	}
	use.DnsName = "api"
	if ActionMatchesTemplate(storedTemplate, buildTestAction(t, use)) {
		t.Error("a use naming another record matches")
	}
	// a template's own scope must be set, a use's not, and kinds must agree
	plain := buildTestAction(t, testBuildableActions()["dns_set"])
	if ActionMatchesTemplate(plain, plain) {
		t.Error("an action that is no template matches as one")
	}
	if ActionMatchesTemplate(storedTemplate, storedTemplate) {
		t.Error("a template matches as a use")
	}
	other := buildTestAction(t, testBuildableActions()["dns_delete"])
	if ActionMatchesTemplate(storedTemplate, other) {
		t.Error("another kind matches")
	}
}

// mail_send's template (owner decision 613) is its alias and its allowed set alone: scope set, the recipients distinct
// and in byte order, so the same set asked in another order or with a repeat is the same action, and no body hash or
// preview. A mail from its alias to a subset falls inside it whatever its text; one to a recipient outside the set, or
// from another alias, does not.
func TestMailTemplateNamesItsAliasAndAllowedSet(t *testing.T) {
	template, err := NewMailTemplateAction("ops", []string{"bob@example.net", "alice@example.com", "bob@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	action := template.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionMail || !action.GetScope() || action.GetVersion() != 1 ||
		action.GetAlias() != "ops" || !slices.Equal(action.GetRecipients(), []string{"alice@example.com", "bob@example.net"}) ||
		action.GetBodySha256() != nil || action.GetPreview() != "" {
		t.Fatalf("the template %+v", action)
	}
	reordered, err := NewMailTemplateAction("ops", []string{"alice@example.com", "bob@example.net"})
	if err != nil || !bytes.Equal(reordered.Bytes, template.Bytes) {
		t.Errorf("the same set in another order: %v", err)
	}
	if parsed, err := ParseStoredCanonicalAction(template.Bytes); err != nil || !proto.Equal(parsed.Action, action) {
		t.Errorf("the template's bytes as the verifiers take them: %v", err)
	}

	use := func(alias string, recipients ...string) *StoredCanonicalAction {
		mail := proto.Clone(testBuildableActions()["mail_send"]).(*protocol.CanonicalAction)
		mail.Alias = alias
		mail.Recipients = recipients
		return buildTestAction(t, mail)
	}
	for _, recipients := range [][]string{{"alice@example.com"}, {"bob@example.net"}, {"bob@example.net", "alice@example.com"}} {
		if !ActionMatchesTemplate(template, use("ops", recipients...)) {
			t.Errorf("a mail to %v from the template's alias does not fall inside it", recipients)
		}
	}
	if ActionMatchesTemplate(template, use("ops", "alice@example.com", "mallory@example.com")) {
		t.Error("a mail naming a recipient outside the set falls inside it")
	}
	if ActionMatchesTemplate(template, use("other", "alice@example.com")) {
		t.Error("a mail from another alias falls inside it")
	}
}

// A mail template names its alias and at least one recipient, none empty, and fills no body hash or preview (the
// mail row's TemplateRequired and TemplateEmpty), so no template covers every alias or every recipient, and none reads
// as one message's: each refused, built by NewMailTemplateAction or directly.
func TestMailTemplateHeldToItsRow(t *testing.T) {
	for _, c := range []struct {
		name       string
		alias      string
		recipients []string
	}{
		{name: "no alias", alias: "", recipients: []string{"alice@example.com"}},
		{name: "no recipient", alias: "ops", recipients: nil},
		{name: "an empty recipient", alias: "ops", recipients: []string{"alice@example.com", ""}},
	} {
		if _, err := NewMailTemplateAction(c.alias, c.recipients); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	direct := func(mutate func(template *protocol.CanonicalAction)) error {
		template := &protocol.CanonicalAction{
			Kind: uint32(SidecarActionMail), Scope: true, Recipients: []string{"alice@example.com"}, Alias: "ops",
		}
		mutate(template)
		_, err := NewCanonicalAction(template)
		return err
	}
	if err := direct(func(template *protocol.CanonicalAction) {}); err != nil {
		t.Fatalf("the alias and the set alone: %v", err)
	}
	for name, mutate := range map[string]func(template *protocol.CanonicalAction){
		"a body hash":   func(template *protocol.CanonicalAction) { template.BodySha256 = bytes.Repeat([]byte{0x42}, 32) },
		"a preview":     func(template *protocol.CanonicalAction) { template.Preview = "the quarterly numbers" },
		"no alias":      func(template *protocol.CanonicalAction) { template.Alias = "" },
		"no recipients": func(template *protocol.CanonicalAction) { template.Recipients = nil },
	} {
		if err := direct(mutate); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a template with %s: %v", name, err)
		}
	}
	// a full mail still fills its body hash and preview
	if _, err := NewCanonicalAction(testBuildableActions()["mail_send"]); err != nil {
		t.Errorf("a full mail: %v", err)
	}
}

func TestAgentMayOnlyRaiseRisk(t *testing.T) {
	action := buildTestAction(t, testBuildableActions()["dns_set"])
	for _, c := range []struct {
		policy     SidecarRisk
		agentAsked SidecarRisk
		want       SidecarRisk
	}{
		{policy: SidecarRiskNormal, agentAsked: SidecarRiskNormal, want: SidecarRiskNormal},
		{policy: SidecarRiskNormal, agentAsked: SidecarRiskHigh, want: SidecarRiskHigh},
		{policy: SidecarRiskHigh, agentAsked: SidecarRiskNormal, want: SidecarRiskHigh},
		{policy: SidecarRiskHigh, agentAsked: SidecarRiskUnspecified, want: SidecarRiskHigh},
		{policy: SidecarRiskUnspecified, agentAsked: SidecarRiskUnspecified, want: SidecarRiskNormal},
		{policy: SidecarRiskNormal, agentAsked: SidecarRisk(7), want: SidecarRiskNormal},
	} {
		if got := CanonicalActionRisk(action, c.policy, c.agentAsked); got != c.want {
			t.Errorf("policy %d, agent %d: %d, want %d", c.policy, c.agentAsked, got, c.want)
		}
	}
}

// Each server path admits its column and nothing more: a dns action's fields pass, a field outside the column and a
// kind no server path takes are refused.
func TestServerPathsHoldToTheirColumns(t *testing.T) {
	actions := testBuildableActions()
	if err := CheckCanonicalActionForServer(buildTestAction(t, actions["dns_set"])); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"mail_send", "agent_config_write", "restore", "alias_create"} {
		if err := CheckCanonicalActionForServer(buildTestAction(t, actions[name])); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s on a server path answered %v", name, err)
		}
	}
	// an action a gate takes that carries a field outside its column, parsed straight from bytes
	widened := proto.Clone(actions["dns_set"]).(*protocol.CanonicalAction)
	widened.Version = 1
	widened.Preview = "a preview no gate may see"
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(widened)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStoredCanonicalAction(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCanonicalActionForServer(parsed); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("a dns action with a preview answered %v", err)
	}
}

// The descriptor lint: every field CanonicalAction declares is claimed by a row or by every action, so a field
// record.proto adds cannot go unbuilt or unrefused; local_port, weight, alpn and socket_name are gone from it, their
// numbers reserved, and are ApprovalRequest's 14, 15, 16 and 17, which a row's request column names (QD-740, QD-772),
// a row requiring only what its column names; field 37 is filled only at version 2, field 49 only at version 5,
// fields 120 and 121 only at version 6, a publish's alone (QD-1510), and field 38 only at the versions that seal a
// detail, 3 and 4 always and 5 on kinds 19 and 21 (DESIGN-COMPUTE §16.3); and every row's fields exist.
func TestKindTableCoversTheDescriptor(t *testing.T) {
	descriptor := (&protocol.CanonicalAction{}).ProtoReflect().Descriptor()
	fields := descriptor.Fields()
	claimed := map[protoreflect.FieldNumber]bool{}
	for _, number := range canonicalActionCommonFields {
		claimed[number] = true
	}
	for _, number := range []protoreflect.FieldNumber{23, 24, 25, 34} {
		if fields.ByNumber(number) != nil || !descriptor.ReservedRanges().Has(number) {
			t.Errorf("field %d left CanonicalAction, and record.proto does not reserve it", number)
		}
	}
	requestFields := (&protocol.ApprovalRequest{}).ProtoReflect().Descriptor().Fields()
	for number, name := range map[protoreflect.FieldNumber]protoreflect.Name{
		approvalRequestFieldLocalPort: "local_port", approvalRequestFieldWeight: "weight", approvalRequestFieldAlpn: "alpn",
		approvalRequestFieldSocketName: "socket_name",
	} {
		if field := requestFields.ByNumber(number); field == nil || field.Name() != name {
			t.Errorf("ApprovalRequest's field %d is not %s", number, name)
		}
		if !slices.Contains(approvalRequestDetailFields, number) {
			t.Errorf("ApprovalRequest's field %d is no detail field", number)
		}
	}
	for _, row := range canonicalActionKindRows {
		for _, number := range slices.Concat(row.Required, row.Optional, row.Version2, row.Version5, row.Version6, row.Version7, row.Version9, row.Version10, row.Server, row.TemplateRequired) {
			if fields.ByNumber(number) == nil {
				t.Errorf("kind %d names field %d, which CanonicalAction lacks", row.Kind, number)
			}
			claimed[number] = true
		}
		for _, number := range row.Request {
			if !slices.Contains(approvalRequestDetailFields, number) {
				t.Errorf("kind %d's request binds field %d, which is none of socket_name, local_port, weight and alpn", row.Kind, number)
			}
		}
		for _, number := range row.RequestRequired {
			if !slices.Contains(row.Request, number) {
				t.Errorf("kind %d's request requires field %d, which its request column does not name", row.Kind, number)
			}
		}
		if slices.Contains(slices.Concat(row.Required, row.Optional), canonicalActionFieldVersioning) {
			t.Errorf("kind %d fills field 37 outside version 2", row.Kind)
		}
		if 0 < len(row.Version2) && !slices.Contains(row.Versions, 2) {
			t.Errorf("kind %d has version-2 fields and no version 2", row.Kind)
		}
		alwaysSealed := slices.Contains(row.Versions, canonicalActionVersionAccessRequest) || slices.Contains(row.Versions, canonicalActionVersionSealedGrant)
		sealedVersion := alwaysSealed || slices.Contains(row.Versions, canonicalActionVersionCompute)
		fillsDetail := slices.Contains(slices.Concat(row.Required, row.Optional), canonicalActionFieldSealedDetail)
		if (fillsDetail && !sealedVersion) || (alwaysSealed && !fillsDetail) {
			t.Errorf("kind %d fills field 38 outside versions 3, 4 and 5, or takes 3 or 4 without it", row.Kind)
		}
		if 0 < len(row.Version5) && !slices.Contains(row.Versions, canonicalActionVersionCompute) {
			t.Errorf("kind %d has version-5 fields and no version 5", row.Kind)
		}
		// version 6 is a publish's alone, which takes it only with its fields (QD-1510)
		if (0 < len(row.Version6)) != slices.Contains(row.Versions, canonicalActionVersionTlsSignIn) ||
			(0 < len(row.Version6) && row.Kind != SidecarActionPublish) {
			t.Errorf("kind %d has version-6 fields %v and versions %v", row.Kind, row.Version6, row.Versions)
		}
		// version 7 is a publish re-file's alone, which takes it only with its fields (QD-1867)
		if (0 < len(row.Version7)) != slices.Contains(row.Versions, canonicalActionVersionTlsRefile) ||
			(0 < len(row.Version7) && row.Kind != SidecarActionPublish) {
			t.Errorf("kind %d has version-7 fields %v and versions %v", row.Kind, row.Version7, row.Versions)
		}
		// version 9 is a mail category's alone, which takes it only with its fields
		if (0 < len(row.Version9)) != slices.Contains(row.Versions, canonicalActionVersionCategory) ||
			(0 < len(row.Version9) && row.Kind != SidecarActionAliasCreate) {
			t.Errorf("kind %d has version-9 fields %v and versions %v", row.Kind, row.Version9, row.Versions)
		}
		if slices.Contains(row.Versions, canonicalActionVersionHarnessGrant) != (row.Kind == SidecarActionAccessRequest) {
			t.Errorf("kind %d has incorrect Harness grant versions %v", row.Kind, row.Versions)
		}
		// version 10 is the same kind's for one agent, which it takes only with its fields
		if (0 < len(row.Version10)) != slices.Contains(row.Versions, canonicalActionVersionAgentRequest) ||
			(0 < len(row.Version10) && row.Kind != SidecarActionAccessRequest) {
			t.Errorf("kind %d has version-10 fields %v and versions %v", row.Kind, row.Version10, row.Versions)
		}
		for _, number := range slices.Concat(row.Server, row.TemplateRequired) {
			if !row.allows(number, row.Versions[0]) && !slices.Contains(row.Version2, number) && !slices.Contains(row.Version6, number) &&
				!slices.Contains(row.Version7, number) && !row.allows(number, canonicalActionVersionHarnessGrant) &&
				!slices.Contains(row.Version10, number) {
				t.Errorf("kind %d lets a server see, or has a template fill, field %d, which it never fills", row.Kind, number)
			}
		}
		for _, number := range row.TemplateEmpty {
			if !row.allows(number, row.Versions[0]) || slices.Contains(row.TemplateRequired, number) || slices.Contains(row.TemplateBound, number) {
				t.Errorf("kind %d has a template leave field %d empty, which it never fills or a template binds", row.Kind, number)
			}
		}
		// no server path sees a prefix or a target's port in the clear (owner decision 220)
		for _, number := range []protoreflect.FieldNumber{9, 27} {
			if slices.Contains(row.Server, number) {
				t.Errorf("kind %d lets a server see field %d", row.Kind, number)
			}
		}
	}
	for i := 0; i < fields.Len(); i += 1 {
		if number := fields.Get(i).Number(); !claimed[number] {
			t.Errorf("field %d is claimed by no row", number)
		}
	}
	// the rows are SidecarActionKind's, each once, in order
	kinds := []SidecarActionKind{}
	for _, row := range canonicalActionKindRows {
		kinds = append(kinds, row.Kind)
	}
	if !slices.IsSorted(kinds) || len(slices.Compact(slices.Clone(kinds))) != len(kinds) {
		t.Errorf("rows out of order or repeated: %v", kinds)
	}
}

// An http publish under accounts, its grant's fields filled and neither sign-in field set.
func testSignInPublishAction() *protocol.CanonicalAction {
	return &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Host: "shop.example", Port: 443,
		Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS), AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP),
		ExpiresMillis: 1762387200000, GrantDst: []string{"dns:shop.example", "sock:tls/443/shop.example"},
		GrantAllow: []string{"publish", "listen"}, RuleId: bytes.Repeat([]byte{0x46}, 16), Subject: bytes.Repeat([]byte{0x47}, 16),
	}
}

// A publish setting open_routes or visitor_pays builds at version 6 whoever builds it, and one setting neither keeps
// version 1 (QD-1510). At version 6 it round-trips through every parser, carries both fields to a server path, and is
// refused whole by a reader that knows no version 6, as an approver built before it refuses it rather than render a
// card without them; asked at version 1 the builder refuses it.
func TestTlsSignInPublishBuildsAtVersion6(t *testing.T) {
	plain := buildTestAction(t, testSignInPublishAction())
	if plain.Action.GetVersion() != 1 {
		t.Errorf("a publish setting neither builds at version %d", plain.Action.GetVersion())
	}
	before := []uint32{1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest, canonicalActionVersionSealedGrant,
		canonicalActionVersionCompute}
	sets := map[string]func(action *protocol.CanonicalAction){
		"open_routes": func(action *protocol.CanonicalAction) { action.OpenRoutes = true },
		"visitor_pays": func(action *protocol.CanonicalAction) {
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED)
		},
		"both": func(action *protocol.CanonicalAction) {
			action.OpenRoutes = true
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
		},
		"visitor_pays off, written": func(action *protocol.CanonicalAction) {
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF)
		},
	}
	for name, set := range sets {
		action := testSignInPublishAction()
		set(action)
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if stored.Action.GetVersion() != canonicalActionVersionTlsSignIn || action.GetVersion() != 0 {
			t.Errorf("%s: built at version %d, the caller's at %d", name, stored.Action.GetVersion(), action.GetVersion())
		}
		parsed, err := ParseStoredCanonicalAction(stored.Bytes)
		if err != nil || parsed.Action.GetOpenRoutes() != action.GetOpenRoutes() || parsed.Action.GetVisitorPays() != action.GetVisitorPays() {
			t.Errorf("%s: parses as %v (%v)", name, parsed, err)
		}
		if err := CheckCanonicalActionForServer(stored); err != nil {
			t.Errorf("%s: a server path refuses it: %v", name, err)
		}
		if _, err := parseStoredCanonicalAction(stored.Bytes, testRecordVersionsKnown(before...)); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
			t.Errorf("%s: a reader that knows versions 1 to 5 answers %v", name, err)
		}
		if _, err := newCanonicalAction(action, testRecordVersionsKnown(before...)); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
			t.Errorf("%s: a builder that knows versions 1 to 5 answers %v", name, err)
		}
		atOne := proto.Clone(action).(*protocol.CanonicalAction)
		atOne.Version = 1
		if _, err := NewCanonicalAction(atOne); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s at version 1: %v", name, err)
		}
		if bytes.Equal(stored.Bytes, plain.Bytes) {
			t.Errorf("%s: the action's bytes are the plain publish's", name)
		}
	}
}

// What every parser refuses of version 6 and its fields, each from bytes no builder would write: either field at
// another version, version 6 on another kind, setting neither, holding a field outside the publish row, a visitors-pay
// mode acl.proto does not name, and either field where §13.7 gives it no meaning (visitors pay on link, public or raw,
// open routes under link or public or raw), as the policy check refuses a grant's.
func TestTlsSignInPublishRefusals(t *testing.T) {
	link, public := uint32(protocol.AclAudience_ACL_AUDIENCE_LINK), uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC)
	raw := uint32(protocol.AclAppMode_ACL_APP_MODE_RAW)
	ask := uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
	cases := map[string]func(action *protocol.CanonicalAction){
		"open_routes at version 1":  func(action *protocol.CanonicalAction) { action.Version = 1; action.OpenRoutes = true },
		"visitor_pays at version 5": func(action *protocol.CanonicalAction) { action.Version = 5; action.VisitorPays = ask },
		"version 6 setting neither": func(action *protocol.CanonicalAction) { action.Version = 6 },
		"a field outside the row": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.OpenRoutes = true
			action.Preview = "a preview"
		},
		"an unnamed visitors' mode": func(action *protocol.CanonicalAction) { action.Version = 6; action.VisitorPays = 9 },
		"visitors pay under link": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.Audience = link
			action.VisitorPays = ask
		},
		"visitors pay under public": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.Audience = public
			action.VisitorPays = ask
		},
		"visitors pay raw": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.AppMode = raw
			action.VisitorPays = ask
		},
		"open routes under link": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.Audience = link
			action.OpenRoutes = true
		},
		"open routes under public": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.Audience = public
			action.OpenRoutes = true
		},
		"open routes raw": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.AppMode = raw
			action.OpenRoutes = true
		},
		"an unnamed audience": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.Audience = 9
			action.OpenRoutes = true
		},
		"another kind at version 6": func(action *protocol.CanonicalAction) {
			action.Kind = uint32(SidecarActionListen)
			action.Version = 6
			action.OpenRoutes = true
		},
		"kind 5 at version 6": func(action *protocol.CanonicalAction) {
			action.Kind = uint32(SidecarActionEgressChange)
			action.Version = 6
			action.OpenRoutes = true
		},
		"a kind with no row at 6": func(action *protocol.CanonicalAction) { action.Kind = 6; action.Version = 6; action.OpenRoutes = true },
		"open_routes on a dns write": func(action *protocol.CanonicalAction) {
			action.Kind = uint32(SidecarActionDnsSet)
			action.Version = 1
			action.OpenRoutes = true
		},
	}
	for name, edit := range cases {
		action := testSignInPublishAction()
		edit(action)
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseStoredCanonicalAction(encoded); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: the parser answered %v", name, err)
		}
		if _, err := NewCanonicalAction(action); err == nil {
			t.Errorf("%s: the builder built it", name)
		}
	}
	// the nearest that pass: each field where §13.7 gives it a meaning, under every audience that signs visitors in
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		action := testSignInPublishAction()
		action.Audience, action.OpenRoutes, action.VisitorPays = uint32(audience), true, ask
		if _, err := NewCanonicalAction(action); err != nil {
			t.Errorf("both fields under %s: %v", audience, err)
		}
	}
}

// A publish template binds its open routes and visitors-pay mode set or not (TemplateBound): one that opens no routes
// covers no use that opens some, nor one leaving visitors' pay off a use that asks them, since its approver never saw
// either; one that sets them covers only uses that set them alike, and a version-1 template no version-6 use.
func TestTlsSignInPublishTemplateBindsTheSignInFields(t *testing.T) {
	template := func(edit func(action *protocol.CanonicalAction)) *StoredCanonicalAction {
		action := testSignInPublishAction()
		action.Scope = true
		edit(action)
		return buildTestAction(t, action)
	}
	use := func(edit func(action *protocol.CanonicalAction)) *StoredCanonicalAction {
		action := testSignInPublishAction()
		edit(action)
		return buildTestAction(t, action)
	}
	routes := func(action *protocol.CanonicalAction) { action.OpenRoutes = true }
	routesAsk := func(action *protocol.CanonicalAction) {
		action.OpenRoutes = true
		action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
	}
	routesRequired := func(action *protocol.CanonicalAction) {
		action.OpenRoutes = true
		action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED)
	}
	nothing := func(action *protocol.CanonicalAction) {}
	cases := []struct {
		name     string
		template *StoredCanonicalAction
		use      *StoredCanonicalAction
		matches  bool
	}{
		{name: "the same fields", template: template(routesAsk), use: use(routesAsk), matches: true},
		{name: "a use asking visitors to pay under a template that does not", template: template(routes), use: use(routesAsk)},
		{name: "a use with another visitors-pay mode", template: template(routesAsk), use: use(routesRequired)},
		{name: "a version-1 template and a version-6 use", template: template(nothing), use: use(routes)},
		{name: "a version-1 template and use", template: template(nothing), use: use(nothing), matches: true},
	}
	for _, c := range cases {
		if matches := ActionMatchesTemplate(c.template, c.use); matches != c.matches {
			t.Errorf("%s: matches %t", c.name, matches)
		}
	}
}
