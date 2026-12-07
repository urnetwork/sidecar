//go:build !sidecar_http && !js

// The tls block saved through TEAM's writer on T2's fake api, every reader recompiling the head with CompileAcl
// (§13.7; tls-signin-plan-route-table-store; D-CORE-13): a network with no document's record lands as a head the
// readers take with their rows unchanged, and its first document takes the block in; a document's block is saved
// through the policy's own save, its rows unchanged; an edit that changes nothing saves nothing; a record beside a
// document, a scope the network does not hold, a head that moved and a save no person confirmed are refused.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The routes the tests set on the wiki's endpoint.
var testTlsSaveRoutes = []sidecar.AclTlsRoute{
	{Prefix: "/", Mode: sidecar.AclTlsRouteModeRequired},
	{Prefix: "/api", Mode: sidecar.AclTlsRouteModePublic},
}

// The edit that sets them.
func testTlsSaveEdit(source []byte) ([]byte, error) {
	return sidecar.SetTlsEndpointRoutes(source, "tls/443/wiki", testTlsSaveRoutes)
}

// The wiki's rules as the readers compile head at state.
func testTlsSaveReaderRules(t *testing.T, head *sidecar.ConfigHead, state *sidecar.ConfigState) *sidecar.AclTlsEndpoint {
	t.Helper()
	input, err := sidecar.NewAclCompileInput(head, sidecar.ConfigCompileRowsOf(state))
	if err != nil {
		t.Fatal(err)
	}
	local, err := sidecar.CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	return local.TlsEndpointRules("tls/443/wiki")
}

// A network with no document keeps its block alone: the record lands, the projection the readers compile is the bytes
// it was, their local policy holds the routes, and the network's first document takes the block in, its text
// unchanged, the head dropping the record.
func TestTlsBlockSaveRecordLands(t *testing.T) {
	world := newTestAclSaveWorld(t)
	state := world.caughtUp(world.client)
	head, version := world.head()
	if head.File(sidecar.ConfigHeadPolicyPath) != nil {
		t.Fatal("the world starts with a document")
	}
	plan, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Edit: testTlsSaveEdit, Now: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Unchanged || plan.Block.Endpoint("tls/443/wiki") == nil || plan.Head.File(sidecar.ConfigHeadTlsPath) == nil {
		t.Fatalf("the plan: %+v", plan)
	}
	rows := sidecar.ConfigCompileRowsOf(state)
	before, err := sidecar.CompileProjectionRows(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	after, err := sidecar.CompileProjectionRows(plan.Head, rows)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the record moved the projection: %v", err)
	}
	if _, err := sidecar.TlsBlockSave(world.ctx, world.ownerWriter, plan, nil); err != nil {
		t.Fatal(err)
	}
	saved, savedVersion := world.head()
	record := saved.File(sidecar.ConfigHeadTlsPath)
	if savedVersion <= version || saved.File(sidecar.ConfigHeadPolicyPath) != nil {
		t.Fatalf("the saved head at %d: %s", savedVersion, record)
	}
	if block, err := sidecar.ParseAclTlsRecord(record); err != nil || !slices.Equal(block.Endpoint("tls/443/wiki").Routes, testTlsSaveRoutes) {
		t.Fatalf("the saved record: %s, %v", record, err)
	}
	readers := world.caughtUp(world.client)
	if readers.Base().GetConfigVersion() != savedVersion {
		t.Fatalf("the readers stand at %d", readers.Base().GetConfigVersion())
	}
	acl, err := readers.Acl()
	if err != nil || acl.HasDocument() {
		t.Fatalf("the readers' rows: %v", err)
	}
	if rules := testTlsSaveReaderRules(t, saved, readers); !slices.Equal(rules.Routes, testTlsSaveRoutes) {
		t.Errorf("the readers' rules: %+v", rules)
	}

	// a scope host whose scope the network does not hold is refused, as in a document
	if _, err := sidecar.PlanAclTlsRecordSave(saved, readers, []byte(`{"tls": {"tls/443/wiki.eng": {}}}`)); !errors.Is(err, sidecar.ErrAclPolicyInvalid) {
		t.Errorf("a scope host: %v", err)
	}
	// the network's first document takes the record's block in, and the head drops the record
	first := world.plan(testAclSavePolicyB)
	carried := []byte(`"tls": {"tls/443/wiki": {"routes": {"/": "required", "/api": "public"}}}`)
	if !bytes.Contains(record, carried) || !bytes.Contains(first.Head.File(sidecar.ConfigHeadPolicyPath), carried) ||
		first.Head.File(sidecar.ConfigHeadTlsPath) != nil {
		t.Fatalf("the first document's plan:\n%s", first.Head.File(sidecar.ConfigHeadPolicyPath))
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, first); err != nil {
		t.Fatal(err)
	}
	documented, _ := world.head()
	documentedState := world.caughtUp(world.client)
	if documented.File(sidecar.ConfigHeadTlsPath) != nil {
		t.Error("the record stands beside the document")
	}
	if rules := testTlsSaveReaderRules(t, documented, documentedState); !slices.Equal(rules.Routes, testTlsSaveRoutes) {
		t.Errorf("the document's rules: %+v", rules)
	}
	// and a network with a document keeps its block there, never in a record
	if _, err := sidecar.PlanAclTlsRecordSave(documented, documentedState, record); !errors.Is(err, sidecar.ErrAclTlsRecordBesideDocument) {
		t.Errorf("a record beside a document: %v", err)
	}
}

// A network with a document keeps its block in it: the edit saves through the policy's own save, the document as it
// stood with the block's bytes edited, and the rows the readers compile do not move; an edit beside the block is
// refused, and the same edit again saves nothing.
func TestTlsBlockSaveDocumentKeepsItsRows(t *testing.T) {
	world := newTestAclSaveWorld(t)
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, world.plan(testAclSavePolicyB)); err != nil {
		t.Fatal(err)
	}
	state := world.caughtUp(world.client)
	head, version := world.head()
	plan, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Edit: testTlsSaveEdit, Now: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	want, err := testTlsSaveEdit(head.File(sidecar.ConfigHeadPolicyPath))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plan.Head.File(sidecar.ConfigHeadPolicyPath), want) || plan.Head.File(sidecar.ConfigHeadTlsPath) != nil {
		t.Fatalf("the plan's document:\n%s", plan.Head.File(sidecar.ConfigHeadPolicyPath))
	}
	rows := sidecar.ConfigCompileRowsOf(state)
	before, err := sidecar.CompileProjectionRows(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	after, err := sidecar.CompileProjectionRows(plan.Head, rows)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the document's block moved the projection: %v", err)
	}
	if _, err := sidecar.TlsBlockSave(world.ctx, world.ownerWriter, plan, nil); err != nil {
		t.Fatal(err)
	}
	saved, savedVersion := world.head()
	if savedVersion <= version || !bytes.Equal(saved.File(sidecar.ConfigHeadPolicyPath), want) {
		t.Fatalf("the saved document at %d:\n%s", savedVersion, saved.File(sidecar.ConfigHeadPolicyPath))
	}
	readers := world.caughtUp(world.client)
	if acl, err := readers.Acl(); err != nil || !acl.HasDocument() {
		t.Fatalf("the readers' rows: %v", err)
	}
	if rules := testTlsSaveReaderRules(t, saved, readers); !slices.Equal(rules.Routes, testTlsSaveRoutes) {
		t.Errorf("the readers' rules: %+v", rules)
	}

	// an edit that changes the document beside its block is no tls block edit, whether rows read the change or not
	for name, edit := range map[string]func(source []byte) ([]byte, error){
		"a grant": func(source []byte) ([]byte, error) { return []byte(testAclSavePolicyA), nil },
		"a block no row reads": func(source []byte) ([]byte, error) {
			return bytes.Replace(source, []byte(`"grants"`), []byte(`"discovery": {"allow": ["_ipp._tcp"]}, "grants"`), 1), nil
		},
	} {
		if _, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: saved, State: readers, Edit: edit, Now: world.clock.Now()}); !errors.Is(err, sidecar.ErrAclTlsSaveOutsideBlock) {
			t.Errorf("%s: %v", name, err)
		}
	}

	again, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: saved, State: readers, Edit: testTlsSaveEdit, Now: world.clock.Now()})
	if err != nil || !again.Unchanged {
		t.Fatalf("the same edit again: %+v, %v", again, err)
	}
	if pin, err := sidecar.TlsBlockSave(world.ctx, world.ownerWriter, again, nil); pin != nil || err != nil {
		t.Errorf("an unchanged plan saved: %v, %v", pin, err)
	}
	if _, unchangedVersion := world.head(); unchangedVersion != savedVersion {
		t.Errorf("an unchanged plan moved the head to %d", unchangedVersion)
	}
}

// Nothing is saved but on a person's confirmation, by a writer, on the head the plan stood on.
func TestTlsBlockSaveRefused(t *testing.T) {
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed, 0} {
		if pin, err := (&sidecar.Sidecar{}).SaveTlsBlock(t.Context(), testTlsSaveEdit, origin); !errors.Is(err, sidecar.ErrSidecarActMode) || pin != nil {
			t.Errorf("origin %d: %v, %v", origin, pin, err)
		}
	}

	world := newTestAclSaveWorld(t)
	state := world.caughtUp(world.client)
	head, version := world.head()
	plan, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Edit: testTlsSaveEdit, Now: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.TlsBlockSave(world.ctx, nil, plan, nil); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
		t.Errorf("no writer: %v", err)
	}
	record := plan.Head.File(sidecar.ConfigHeadTlsPath)
	if _, err := sidecar.AclTlsRecordSave(world.ctx, nil, head, state, record, nil); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
		t.Errorf("no writer for a record: %v", err)
	}
	if _, unchanged := world.head(); unchanged != version {
		t.Fatalf("a refused save moved the head to %d", unchanged)
	}

	// two plans on one head: the first lands, and the second, whose head moved, is refused
	other, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Now: world.clock.Now(),
		Edit: func(source []byte) ([]byte, error) {
			return sidecar.SetTlsEndpointInvites(source, "tls/443/wiki", []string{"dana@acme.example"})
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.TlsBlockSave(world.ctx, world.ownerWriter, plan, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.TlsBlockSave(world.ctx, world.ownerWriter, other, nil); !errors.Is(err, sidecar.ErrAclSaveStale) {
		t.Errorf("a plan whose head moved: %v", err)
	}
	if !errors.Is(func() error {
		_, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Now: world.clock.Now(),
			Edit: func(source []byte) ([]byte, error) { return []byte(`{"tls": {}, "grants": []}`), nil }})
		return err
	}(), sidecar.ErrAclTlsRecordInvalid) {
		t.Error("an edit that answers no record was planned")
	}

	// a member's device that holds no AdminSet role is no config writer: it saves no block, and an admin's device sets
	// the routes, the front serving every route required until then
	member := testWriterId("plain member")
	if _, err := world.admitMember("plain member"); err != nil {
		t.Fatal(err)
	}
	device := testWriterDeviceOf("plain device", member)
	_, err = world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.header(), NetworkId: world.networkId.Bytes(), SidecarId: device.sidecarId.Bytes(),
		IdentityPublicKey: sidecartest.IdentityPublicKeyOf(device.key), IdentityAlg: "mldsa65-ed25519", MemberId: member.Bytes(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	memberState := world.caughtUp(world.client)
	memberHead, _ := world.head()
	memberPlan, err := sidecar.PlanTlsBlockSave(world.ctx, &sidecar.TlsBlockSaveInput{Head: memberHead, State: memberState, Now: world.clock.Now(),
		Edit: func(source []byte) ([]byte, error) {
			return sidecar.SetTlsEndpointRoutes(source, "tls/443/blog", testTlsSaveRoutes)
		}})
	if err != nil {
		t.Fatal(err)
	}
	writer := world.writer(device, world.client, nil, 0.5, nil)
	if _, err := sidecar.TlsBlockSave(world.ctx, writer, memberPlan, nil); !errors.Is(err, sidecar.ErrConfigWriterNotWriter) {
		t.Errorf("a non-writer's save: %v", err)
	}
}
