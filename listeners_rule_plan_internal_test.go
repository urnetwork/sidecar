//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The rule plan's own parts: the document edit, the listeners rule it writes as Team's starting document holds it, the
// daemon's rule methods over a component with no reach installed, and what a browser asks the person's key before an add.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The rule joins the document's grants in place, or a grants member where it has none; a document that is no object
// takes none.
func TestListenersRuleDocumentAppendsInPlace(t *testing.T) {
	grant := []byte(`{ "src": ["autogroup:tagged"], "dst": ["listener:*"], "allow": ["dial"] }`)
	written := "{\n  // ours\n  \"grants\": [\n    { \"src\": [\"autogroup:member\"], \"dst\": [\"autogroup:self\"], \"allow\": [\"dial\"] }, // one\n  ],\n}\n"
	edited, err := listenersRuleDocument([]byte(written), grant)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  // ours\n  \"grants\": [\n    { \"src\": [\"autogroup:member\"], \"dst\": [\"autogroup:self\"], \"allow\": [\"dial\"] }, " +
		string(grant) + ", // one\n  ],\n}\n"
	if string(edited) != want {
		t.Errorf("edited:\n%s", edited)
	}
	edited, err = listenersRuleDocument([]byte(`{ "tagOwners": { "tag:server": ["autogroup:member"] } }`), grant)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParseAclPolicy(edited)
	if err != nil || len(policy.Grants) != 1 || len(policy.TagOwners) != 1 {
		t.Errorf("a grants member added: %s, %v", edited, err)
	}
	for _, source := range []string{`[]`, `{ "grants": {} }`, `not hujson`} {
		if _, err := listenersRuleDocument([]byte(source), grant); err == nil {
			t.Errorf("%s took a rule", source)
		}
	}
}

// For a socket with no listeners rule, the plan writes the rule Team's starting document holds, by its canonical form.
func TestListenersRuleIsTheStartingDocumentsListenersRule(t *testing.T) {
	question := &listenersRuleQuestion{viewerId: testConfigId("viewer"), hostId: testConfigId("host"),
		entry: &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
			Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5432}}
	grant, ok := listenersRuleGrant(ListenersFixNoListenersRule, question)
	if !ok {
		t.Fatal("no grant")
	}
	planned, err := ParseAclPolicy(append(append([]byte(`{ "grants": [`), grant...), ']', '}'))
	if err != nil {
		t.Fatal(err)
	}
	start, err := ParseAclPolicy(AclTeamStartDocumentFor(AuthFeatureListeners))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range start.Grants {
		if string(aclGrantCanonical(&start.Grants[i])) == string(aclGrantCanonical(&planned.Grants[0])) {
			found = true
		}
	}
	if !found {
		t.Errorf("the planned rule %s is not the starting document's", grant)
	}
	for _, kind := range []protocol.ListenersEntryKind{protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK,
		protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH} {
		question.entry = &protocol.ListenersEntry{Kind: kind, Port: 22}
		if _, ok := listenersRuleGrant(ListenersFixNarrowed, question); ok {
			t.Errorf("%v took a rule", kind)
		}
	}
}

// A rules backend that holds no verified state.
type testListenersRulesNone struct{}

// See ListenersRules.
func (self *testListenersRulesNone) Source(ctx context.Context) (*ListenersRuleSource, error) {
	return nil, ErrListenersNoState
}

// See ListenersRules.
func (self *testListenersRulesNone) Plan(ctx context.Context, source *ListenersRuleSource, document []byte) (*AclSavePlan, error) {
	return nil, ErrListenersNoState
}

// See ListenersRules.
func (self *testListenersRulesNone) MayEdit() bool {
	return false
}

// See ListenersRules.
func (self *testListenersRulesNone) Save(ctx context.Context, document []byte, base *ListenersRuleBase) error {
	return ErrListenersNoState
}

// The daemon's listeners.plan_rule finds the entry in the viewer's List as a local Sidecar does, and asks the rules
// for the state; listeners.add_rule is a Confirm method, refused to any other origin before a plan is read, and an
// unknown plan is stale.
func TestListenersRuleReachesTheDaemon(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	settings := DefaultListenersSettings()
	file := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: world.peer.Bytes(), Updated: world.now.UnixMilli(),
		Entries: []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
			Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5432, Bind: "0.0.0.0", Desc: "postgres",
			DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM}}}
	data, err := MarshalListenersFile(file, settings)
	if err != nil {
		t.Fatal(err)
	}
	world.read = &ListenersFileRead{SidecarId: world.peer, Signer: world.peer, Version: 2, Data: data}
	daemon := NewDaemonListeners(&DaemonListenersArgs{
		Component:       func(call *DaemonCall) (*ListenersComponent, error) { return world.component, nil },
		HarnessAncestor: func(ctx context.Context, call *DaemonCall) bool { return false },
	})
	handlers := map[string]*DaemonMethod{}
	for _, method := range daemon.Methods() {
		handlers[method.Name] = method
	}
	if handlers[DaemonMethodListenersPlanRule] == nil || handlers[DaemonMethodListenersPlanRule].Confirm ||
		handlers[DaemonMethodListenersAddRule] == nil || !handlers[DaemonMethodListenersAddRule].Confirm {
		t.Fatal("the rule methods are not served as their acts ask")
	}
	call := func(name string, params any, confirmed bool) (any, error) {
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return handlers[name].Handler(context.Background(), &DaemonCall{Params: raw, Confirmed: confirmed})
	}
	entry := &DaemonListenersPlanRuleParams{Sidecar: world.peer.String(), Kind: "socket", Proto: "tcp", Port: 5432}
	if _, err := call(DaemonMethodListenersPlanRule, entry, false); !errors.Is(err, ErrListenersRulesUnavailable) {
		t.Errorf("no rules backend: %v", err)
	}
	world.component.args.Rules = &testListenersRulesNone{}
	if _, err := call(DaemonMethodListenersPlanRule, entry, false); !errors.Is(err, ErrListenersNoState) {
		t.Errorf("no verified state: %v", err)
	}
	missing := *entry
	missing.Port = 5433
	if _, err := call(DaemonMethodListenersPlanRule, &missing, false); !errors.Is(err, ErrListenersEntryNotFound) {
		t.Errorf("an entry no list holds: %v", err)
	}
	add := &DaemonListenersAddRuleParams{PlanId: "not a plan"}
	if _, err := call(DaemonMethodListenersAddRule, add, false); !errors.Is(err, ErrListenersActRefused) {
		t.Errorf("an unconfirmed add: %v", err)
	}
	reply, err := call(DaemonMethodListenersAddRule, add, true)
	if result, ok := reply.(*ListenersRuleResult); err != nil || !ok || result.Result != ListenersRuleStale {
		t.Errorf("an unknown plan: %+v, %v", reply, err)
	}
}

// In a browser the person's own key confirms a rule over the exact plan, its document and the head it goes onto, and an
// answer to another question confirms nothing (owner decision 1165). An app asks nothing here.
func TestListenersRuleInABrowserIsConfirmedForWhatItIs(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	document, base := []byte(`{"grants":[]}`), &ConfigHeadTip{Version: 7, Chain: [sha256.Size]byte{1}}
	confirm := func(document []byte, base *ConfigHeadTip, digest byte) error {
		asked, err := world.core.confirmAclDocument(t.Context(), HarnessSaveAccessRule, document, base, [sha256.Size]byte{digest}, func() []*ApprovalLine {
			return aclPolicyFacts(nil, document, nil)
		})
		if !asked {
			t.Error("nobody was asked")
		}
		return err
	}
	if err := confirm(document, base, 2); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saver.asked, []HarnessSave{HarnessSaveAccessRule}) {
		t.Fatalf("asked for %v", saver.asked)
	}
	saver.message = saver.seen[0]
	for name, err := range map[string]error{
		"another document": confirm([]byte(`{"grants":[{}]}`), base, 2),
		"another version":  confirm(document, &ConfigHeadTip{Version: 8, Chain: base.Chain}, 2),
		"another head":     confirm(document, &ConfigHeadTip{Version: 7, Chain: [sha256.Size]byte{2}}, 2),
		"another plan":     confirm(document, base, 3),
		"the same again":   confirm(document, base, 2),
	} {
		if !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s took the first answer: %v", name, err)
		}
	}
	saver.key = nil
	if err := confirm(document, base, 2); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a browser without the key: %v", err)
	}
	world.core.SetHarnessSavePresence(nil)
	if asked, err := world.core.confirmAclDocument(t.Context(), HarnessSaveAccessRule, document, base, [sha256.Size]byte{2}, func() []*ApprovalLine {
		t.Error("an app made the lines of a sheet")
		return nil
	}); asked || err != nil {
		t.Errorf("in an app: asked %t, %v", asked, err)
	}
}

// While the person was asked, a name of the document came to stand for somebody else: what they confirmed is another
// plan, and it isn't saved, though the head stayed.
func TestAclSaveIsThePlanThatWasAsked(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: newTestConfigNet(t).signedGenesis, ConfigHeadPolicyPath: []byte(`{"grants":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	for name, second := range map[string]byte{"the same plan": 1, "another plan": 2} {
		saver.asked = nil
		digests := []byte{1, second}
		_, err := world.core.aclSaveAsked(t.Context(), HarnessSaveAccessRule, func() (*ConfigWriter, *AclSavePlan, error) {
			// the save itself refuses it for its tests, which nobody ran
			plan := &AclSavePlan{BaseHead: head, Head: head, ref: &ConfigHeadTip{Version: 7}, Digest: [sha256.Size]byte{digests[0]}}
			digests = digests[1:]
			return &ConfigWriter{}, plan, nil
		})
		if err == nil || errors.Is(err, ErrAclSaveUnconfirmed) != (second != 1) || len(saver.asked) != 1 || len(digests) != 0 {
			t.Errorf("%s: %v, asked for %v", name, err, saver.asked)
		}
	}
}

// So is what a browser saves of a public name's routes and invites, in the policy's document or in a record of their own.
func TestTlsBlockSaveIsThePlanThatWasAsked(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: newTestConfigNet(t).signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	document := func(text string, digest byte) *TlsBlockSavePlan {
		// the save itself refuses it for its tests, which nobody ran
		return &TlsBlockSavePlan{BaseHead: head, Head: head, source: []byte(text), document: &AclSavePlan{Head: head, Digest: [sha256.Size]byte{digest}}}
	}
	record := func(text string) *TlsBlockSavePlan {
		return &TlsBlockSavePlan{BaseHead: head, Head: head, record: []byte(text)}
	}
	for name, plans := range map[string]struct {
		shown, now *TlsBlockSavePlan
		same       bool
	}{
		"the same document":                  {shown: document("a", 1), now: document("a", 1), same: true},
		"another document":                   {shown: document("a", 1), now: document("b", 1), same: false},
		"a name stands for somebody else":    {shown: document("a", 1), now: document("a", 2), same: false},
		"the same record":                    {shown: record("a"), now: record("a"), same: true},
		"another record":                     {shown: record("a"), now: record("b"), same: false},
		"a first document came with its own": {shown: record("a"), now: document("a", 1), same: false},
	} {
		saver.asked = nil
		next := []*TlsBlockSavePlan{plans.shown, plans.now}
		_, err := world.core.tlsBlockSaveAsked(t.Context(), func() (*ConfigWriter, *TlsBlockSavePlan, *ConfigHeadTip, error) {
			plan := next[0]
			next = next[1:]
			return &ConfigWriter{}, plan, &ConfigHeadTip{Version: 7}, nil
		})
		if err == nil || errors.Is(err, ErrAclSaveUnconfirmed) == plans.same || !slices.Equal(saver.asked, []HarnessSave{HarnessSaveAccessRules}) || len(next) != 0 {
			t.Errorf("%s: %v, asked for %v", name, err, saver.asked)
		}
	}
	saver.asked = nil
	unchanged := func() (*ConfigWriter, *TlsBlockSavePlan, *ConfigHeadTip, error) {
		return &ConfigWriter{}, &TlsBlockSavePlan{Unchanged: true}, &ConfigHeadTip{Version: 7}, nil
	}
	if pin, err := world.core.tlsBlockSaveAsked(t.Context(), unchanged); pin != nil || err != nil || len(saver.asked) != 0 {
		t.Errorf("a save that changes nothing: %v, %v, asked for %v", pin, err, saver.asked)
	}
}
