//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The rule plan's own parts: the document edit, the listeners rule it writes as Team's starting document holds it, and
// the daemon's rule methods over a component with no reach installed.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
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
