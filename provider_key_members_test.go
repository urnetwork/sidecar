//go:build !ios_extension && !sidecar_http && !js

// "Members' own keys" (provider_key_members.go; DESIGN-THIRD-PASS §56.9, Q-OWN-2): what the word in a network's list of
// providers takes away, that a switch changes nothing else of the network's rules, and who may use it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The word stands once, beside every provider or beside names, and never alone.
func TestComputeProvidersTakeNoProviderKeys(t *testing.T) {
	for source, want := range map[string]string{
		`["*", "no-provider-keys"]`:                          "",
		`["no-provider-keys", "*"]`:                          "",
		`["chutes", "no-provider-keys", "anthropickey"]`:     "",
		`["harness:codex", "no-provider-keys"]`:              "",
		`["no-provider-keys"]`:                               "a list that names no provider",
		`["*", "no-provider-keys", "chutes"]`:                "* beside names",
		`["*", "no-provider-keys", "no-provider-keys"]`:      "* beside names",
		`["chutes", "no-provider-keys", "no-provider-keys"]`: "a name given twice",
		`["chutes", "no-provider-key"]`:                      "not a name this list takes",
	} {
		_, err := ParseAclPolicy([]byte(`{"compute": {"providers": ` + source + `}}`))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", source, err, want)
		}
	}
	// in the other lists it is a name as any
	if _, err := ParseAclPolicy([]byte(`{"compute": {"direct_stopped": ["no-provider-keys"]}}`)); err == nil {
		t.Error("a stop named no provider")
	}
	// and it is no part of the count
	names := []string{}
	for index := range DefaultAclComputeBlockSettings().ProviderMaxCount {
		names = append(names, `"p`+strings.Repeat("x", index%7)+string(rune('a'+index%26))+string(rune('a'+index/26))+`"`)
	}
	full := strings.Join(names, ", ")
	if _, err := ParseAclPolicy([]byte(`{"compute": {"providers": [` + full + `, "no-provider-keys"]}}`)); err != nil {
		t.Errorf("a full list: %v", err)
	}
	if _, err := ParseAclPolicy([]byte(`{"compute": {"providers": [` + full + `, "another", "no-provider-keys"]}}`)); err == nil {
		t.Error("a list over its count")
	}
}

// The word refuses a member's own keys, any address of theirs with them, whatever else the list says, and nobody else:
// not a provider this build has never heard of. The router's gate and the catalog's filter judge alike.
func TestNoProviderKeysRefusesKeysAlone(t *testing.T) {
	const everyone, named, forbidden = "", "its provider is not among the network's allowed providers", "the network doesn't let its members use provider keys of their own"
	for source, want := range map[string]map[string]string{
		`["*", "no-provider-keys"]`: {
			"anthropickey": forbidden, "workkey": forbidden, "chutes": everyone, "someoneadded": everyone,
		},
		`["chutes", "anthropickey", "customkey", "no-provider-keys"]`: {
			"anthropickey": forbidden, "workkey": forbidden, "openaikey": forbidden, "chutes": everyone, "someoneadded": named,
		},
		`["chutes", "anthropickey"]`: {"anthropickey": everyone, "workkey": named, "chutes": everyone},
		`["*"]`:                      {"anthropickey": everyone, "workkey": everyone, "chutes": everyone},
	} {
		network := NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {"providers": `+source+`}}`), true).NetworkModels()
		gate := NewComputeModelGate(network, nil, nil)
		assurance := DefaultComputeAssurance()
		assurance.Providers = network.Providers
		for provider, reason := range want {
			var refused *ComputeModelRefusedError
			err := gate.Allows(provider+"-glm-5.2-high", ComputeLabelNone)
			if (err != nil) != (reason != "") || err != nil && (!errors.As(err, &refused) || refused.Rule != ComputeModelRuleProvider || !strings.Contains(err.Error(), reason)) {
				t.Errorf("%s: the gate says of %s: %v, want %q", source, provider, err, reason)
			}
			if got := assurance.Refusal(provider, ComputeLabelNone); got != reason {
				t.Errorf("%s: the catalog says of %s: %q, want %q", source, provider, got, reason)
			}
		}
		if err := gate.Allows("local-gemma-4-e4b-off", ComputeLabelLocal); err != nil {
			t.Errorf("%s: a local model: %v", source, err)
		}
	}
}

// Off and on again gives back the bytes a person wrote, comments and all; a list that names no key gets every one.
func TestMemberProviderKeysEdit(t *testing.T) {
	every := []string{}
	for _, definition := range ProviderKeyDefinitions() {
		every = append(every, definition.RuleSlug())
	}
	const comment = "// the network's rules\n{\n  \"compute\": {\n    \"assurance_floor\": \"none\", /* since March */\n%s  },\n}\n"
	for name, test := range map[string]struct {
		source string
		// what members may use before, and the list once off and once on again
		before  string
		off, on []string
		same    bool
	}{
		"no document":   {source: "", before: MemberProviderKeysAll, off: []string{"*", AclComputeNoProviderKeys}, on: []string{"*"}},
		"no block":      {source: `{"grants": []}`, before: MemberProviderKeysAll, off: []string{"*", AclComputeNoProviderKeys}, on: []string{"*"}},
		"no list":       {source: strings.Replace(comment, "%s", "", 1), before: MemberProviderKeysAll, off: []string{"*", AclComputeNoProviderKeys}, on: []string{"*"}},
		"every one":     {source: strings.Replace(comment, "%s", "    \"providers\": [\"*\"], // all\n", 1), before: MemberProviderKeysAll, off: []string{"*", AclComputeNoProviderKeys}, on: []string{"*"}, same: true},
		"some":          {source: strings.Replace(comment, "%s", "    \"providers\": [\n      \"chutes\", // hardware\n      \"openaikey\", // the design team's\n    ],\n", 1), before: MemberProviderKeysSome, off: []string{"chutes", "openaikey", AclComputeNoProviderKeys}, on: []string{"chutes", "openaikey"}, same: true},
		"names no keys": {source: strings.Replace(comment, "%s", "    \"providers\": [\"chutes\" /* hardware */],\n", 1), before: MemberProviderKeysNone, off: []string{"chutes", AclComputeNoProviderKeys}, on: append([]string{"chutes"}, every...)},
	} {
		providers := func(source []byte) []string {
			block := testComputeBlockParsed(t, string(source))
			if block == nil || block.Providers == nil {
				return []string{"*"}
			}
			return block.Providers
		}
		source := []byte(test.source)
		if len(source) != 0 && memberProviderKeysOf(providers(source)) != test.before {
			t.Errorf("%s: members may use %s", name, memberProviderKeysOf(providers(source)))
		}
		off, err := editMemberProviderKeys(source, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(providers(off), test.off) || memberProviderKeysOf(providers(off)) != MemberProviderKeysNone {
			t.Errorf("%s: off left %q", name, off)
		}
		if again, err := editMemberProviderKeys(off, false); err != nil || !bytes.Equal(again, off) {
			t.Errorf("%s: off twice: %q, %v", name, again, err)
		}
		on, err := editMemberProviderKeys(off, true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(providers(on), test.on) || memberProviderKeysOf(providers(on)) == MemberProviderKeysNone {
			t.Errorf("%s: on left %q", name, on)
		}
		if test.same && !bytes.Equal(on, source) {
			t.Errorf("%s: off and on made\n%s\nof\n%s", name, on, source)
		}
		if again, err := editMemberProviderKeys(on, true); err != nil || !bytes.Equal(again, on) {
			t.Errorf("%s: on twice: %q, %v", name, again, err)
		}
		for _, written := range []string{"// the network's rules", "/* since March */", "// all", "// hardware", "/* hardware */", "// the design team's"} {
			if bytes.Contains(source, []byte(written)) && (!bytes.Contains(off, []byte(written)) || !bytes.Contains(on, []byte(written))) {
				t.Errorf("%s: lost %q", name, written)
			}
		}
	}
	if _, err := editMemberProviderKeys([]byte(`{"compute": {"providers": []}}`), false); err == nil {
		t.Error("edited a document no reader takes")
	}
}

// An administrator's confirmed act is one signed save, with a policy document and without one; what nobody confirmed, or
// what the rules say already, signs nothing.
func TestSetMemberProviderKeysAtWriter(t *testing.T) {
	for _, document := range []bool{true, false} {
		world := newTestNetworkDisclosureReview(t, document)
		providers := func() []string {
			block, err := testNetworkDisclosureBlock(world.ref.tip.Head, document)
			if err != nil {
				t.Fatal(err)
			}
			if block == nil {
				return nil
			}
			return block.Providers
		}
		for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
			if err := world.core.SetMemberProviderKeys(t.Context(), false, origin); !errors.Is(err, ErrMemberProviderKeysRefused) || world.ref.prepared != 0 {
				t.Fatalf("an act of origin %d: %v, %d prepared", origin, err, world.ref.prepared)
			}
		}
		if err := world.core.SetMemberProviderKeys(t.Context(), true, SidecarActConfirmed); err != nil || world.ref.prepared != 0 {
			t.Fatalf("what stands already: %v, %d prepared", err, world.ref.prepared)
		}
		if err := world.core.SetMemberProviderKeys(t.Context(), false, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		prepared := world.ref.prepared
		if !slices.Equal(providers(), []string{"*", AclComputeNoProviderKeys}) || prepared != 1 {
			t.Fatalf("document %t: off wrote %q in %d saves", document, providers(), prepared)
		}
		if err := world.core.SetMemberProviderKeys(t.Context(), false, SidecarActConfirmed); err != nil || world.ref.prepared != prepared {
			t.Fatalf("off twice: %v, %d prepared", err, world.ref.prepared)
		}
		if err := world.core.SetMemberProviderKeys(t.Context(), true, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(providers(), []string{"*"}) {
			t.Fatalf("document %t: on wrote %q", document, providers())
		}
	}
}

// A page could say that the person confirmed it: in a browser their key does, once, for the Team that the sheet names. A
// refusal, no key and rules that moved while they were asked change nothing, and nobody is asked for what stands already.
func TestSetMemberProviderKeysTakesPresenceInABrowser(t *testing.T) {
	for name, current := range map[string]struct {
		change func(saver *testHarnessSaver, world *testNetworkDisclosureReview)
		asked  int
		want   error
	}{
		"confirmed": {asked: 1},
		"refused": {asked: 1, want: ErrSidecarActPresence, change: func(saver *testHarnessSaver, world *testNetworkDisclosureReview) {
			saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
		}},
		"without a key": {want: ErrSidecarActPresence, change: func(saver *testHarnessSaver, world *testNetworkDisclosureReview) { saver.key = nil }},
		"for rules that moved": {asked: 1, want: ErrAclSaveUnconfirmed, change: func(saver *testHarnessSaver, world *testNetworkDisclosureReview) {
			saver.open = func(context.Context) { world.ref.tip.Version++ }
		}},
	} {
		key := newTestPresenceKey(t, "the members' own keys", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
		world, _ := newTestComputeOverrunWriter(t, key)
		saver := &testHarnessSaver{t: t, key: key}
		saver.on(world.core)
		if err := world.core.SetMemberProviderKeys(t.Context(), true, SidecarActConfirmed); err != nil || len(saver.asked) != 0 {
			t.Fatalf("%s: what stands already: %v, asked %v", name, err, saver.asked)
		}
		if current.change != nil {
			current.change(saver, world)
		}
		err := world.core.SetMemberProviderKeys(t.Context(), false, SidecarActConfirmed)
		if !errors.Is(err, current.want) || len(saver.asked) != current.asked || (world.ref.prepared == 0) != (current.want != nil) {
			t.Fatalf("%s: %v, asked %v, %d prepared", name, err, saver.asked, world.ref.prepared)
		}
		if current.asked == 0 {
			continue
		}
		said := testFactTexts(saver.facts[0])
		if saver.asked[0] != HarnessSaveTeamOwnKeys || !slices.Contains(said, "act: own_keys_off") ||
			!slices.ContainsFunc(saver.facts[0], func(line *ApprovalLine) bool { return line.Id == HarnessSaveFactNetwork }) {
			t.Errorf("%s: asked %v, which says %q", name, saver.asked, said)
		}
	}
}

// What the rules say is read from the installed policy, and a network that takes no rules for compute says so.
func TestMemberProviderKeysRead(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	acl, err := world.net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	install := func(source string) {
		t.Helper()
		engine := NewAclEngine(world.core.Identity().SidecarId, nil, nil, nil)
		if err := engine.Install(acl, &AclLocalPolicy{Compute: testComputeBlockParsed(t, source)}); err != nil {
			t.Fatal(err)
		}
		world.core.ConfigFollower().aclEngine = engine
	}
	for source, want := range map[string]string{
		`{}`: MemberProviderKeysAll,
		`{"compute": {"providers": ["*", "no-provider-keys"]}}`:                   MemberProviderKeysNone,
		`{"compute": {"providers": ["chutes"]}}`:                                  MemberProviderKeysNone,
		`{"compute": {"providers": ["chutes", "openaikey"]}}`:                     MemberProviderKeysSome,
		`{"compute": {"providers": ["chutes", "openaikey", "no-provider-keys"]}}`: MemberProviderKeysNone,
	} {
		install(source)
		if members, err := world.core.MemberProviderKeys(); err != nil || members.Allowed != want || members.Reason != "" {
			t.Errorf("%s: %+v, %v", source, members, err)
		}
	}

	net := newTestConfigNet(t)
	core, _, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, net.ownerMemberId, net.owner)
	if acl, err = net.log.State().Acl(); err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
	if err := engine.Install(acl, &AclLocalPolicy{}); err != nil {
		t.Fatal(err)
	}
	core.ConfigFollower().aclEngine = engine
	if members, err := core.MemberProviderKeys(); !errors.Is(err, ErrAuthFeatureOff) {
		t.Errorf("without the feature: %+v, %v", members, err)
	}
}

// The same act on the Owner's device gets past the role, and on a plain member's doesn't.
func TestSetMemberProviderKeysIsAnAdministrators(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("a plain member")
	for _, each := range []struct {
		memberId Id
		device   testConfigDevice
		may      bool
	}{{memberId: net.ownerMemberId, device: net.owner, may: true}, {memberId: memberId, device: device}} {
		core, _, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, each.memberId, each.device)
		if core.mayAnswerOverrun() != each.may {
			t.Fatalf("may change it: %t", !each.may)
		}
		// no writer runs here, so the Owner's act ends there
		if err := core.SetMemberProviderKeys(t.Context(), false, SidecarActConfirmed); !errors.Is(err, ErrMemberProviderKeysRefused) {
			t.Errorf("an act where nothing can be written: %v", err)
		}
	}
}
