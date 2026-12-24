//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// The same enrollment as ur daemon holds it: no member replica, and its own follower and EVS component in its place.
func testHostAsDaemon(t *testing.T, core *Sidecar) {
	t.Helper()
	replica := core.MemberReplica()
	evs := replica.evs
	core.memberReplica = nil
	// a config fixture's client has no args, and reads no files
	if evs == nil || evs.args == nil {
		return
	}
	core.leg = &sidecarConnectLeg{sidecar: core}
	core.wakes = NewMonitorValue[uint64](0)
	evs.args.Identity = core.Identity
	removeEvs, err := core.AddComponent(NewEvsComponent(evs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeEvs)
}

// The daemon's member reviews over one core, and the app that calls them.
type testMemberReviewWorld struct {
	core    *Sidecar
	scope   MemberReviewScope
	methods map[string]*DaemonMethod
	session chan struct{}
}

func newTestMemberReviewWorld(t *testing.T, core *Sidecar, memberId Id) *testMemberReviewWorld {
	t.Helper()
	return newTestMemberReviewWorldHolding(t, core, memberId, 0)
}

func newTestMemberReviewWorldHolding(t *testing.T, core *Sidecar, memberId Id, sessionReviewCount int) *testMemberReviewWorld {
	t.Helper()
	world := &testMemberReviewWorld{core: core, methods: map[string]*DaemonMethod{}, session: make(chan struct{})}
	identity := core.Identity()
	world.scope = MemberReviewScope{
		Network: identity.NetworkId.String(), SidecarId: identity.SidecarId, Generation: identity.Generation, MemberId: memberId,
	}
	for _, method := range MemberReviewDaemonMethods(&MemberReviewDaemonArgs{
		// pid 200 is a harness's
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200
		},
		SessionReviewCount: sessionReviewCount,
	}) {
		world.methods[method.Name] = method
	}
	return world
}

// Calls name as the person's app, with edit applied to the call.
func (self *testMemberReviewWorld) call(t *testing.T, name string, params any, result any, edit func(call *DaemonCall)) error {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	method := self.methods[name]
	call := &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Network: self.scope.Network,
		NetworkId: self.core.Identity().NetworkId, Sidecar: self.core, Confirmed: method.Confirm, SessionDone: self.session,
	}
	if edit != nil {
		edit(call)
	}
	reply, err := method.Handler(t.Context(), call)
	if err != nil {
		return err
	}
	replied, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if result != nil {
		if err := json.Unmarshal(replied, result); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

// Each caller that is not the person's own app.
func testMemberReviewStrangers() map[string]func(call *DaemonCall) {
	return map[string]func(call *DaemonCall){
		"mcp mode":          func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp },
		"hook mode":         func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook },
		"an agent's hello":  func(call *DaemonCall) { call.Hello.Agent = "helper" },
		"an agent":          func(call *DaemonCall) { call.Agent = &SidecarAgent{} },
		"a container":       func(call *DaemonCall) { call.Hello.fromContainer = true },
		"a harness process": func(call *DaemonCall) { call.Hello.PeerPid = 200 },
		"no named process":  func(call *DaemonCall) { call.Hello.PeerPid = 0 },
		"no sidecar":        func(call *DaemonCall) { call.Sidecar = nil },
		"no session":        func(call *DaemonCall) { call.SessionDone = nil },
	}
}

// Every method refuses a caller that is not the person's own app, every act refuses without the confirmation, and every
// opening refuses an enrollment or a member that is not the daemon's own.
func TestMemberReviewDaemonRefusesOthers(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	testHostAsDaemon(t, core)
	world := newTestMemberReviewWorld(t, core, net.ownerMemberId)
	if err := world.call(t, DaemonMethodMemberReviewPending, &MemberReviewOpenParams{MemberReviewScope: world.scope}, nil, nil); err != nil {
		t.Fatalf("the person's own app: %v", err)
	}
	acts := []string{}
	for name, method := range world.methods {
		if !method.Network {
			t.Errorf("%s takes no network", name)
		}
		if method.Confirm {
			acts = append(acts, name)
			err := world.call(t, name, struct{}{}, nil, func(call *DaemonCall) { call.Confirmed = false })
			if !errors.Is(err, ErrMemberReviewUnconfirmed) {
				t.Errorf("%s without the confirmation: %v", name, err)
			}
		}
		for stranger, edit := range testMemberReviewStrangers() {
			if err := world.call(t, name, struct{}{}, nil, edit); !errors.Is(err, ErrMemberReviewPersonOnly) {
				t.Errorf("%s from %s: %v", name, stranger, err)
			}
		}
	}
	slices.Sort(acts)
	if want := []string{DaemonMethodMemberReviewAutoApprovalsSet, DaemonMethodMemberReviewNetworkDisclosuresAck,
		DaemonMethodMemberReviewPersonalDisclosureAck, DaemonMethodMemberReviewPersonalDisclosureOpen}; !slices.Equal(acts, want) {
		t.Errorf("the confirmed methods are %v, want %v", acts, want)
	}
	for name, edit := range map[string]func(scope *MemberReviewScope){
		"another network":    func(scope *MemberReviewScope) { scope.Network = NewId().String() },
		"no network":         func(scope *MemberReviewScope) { scope.Network = "" },
		"another device":     func(scope *MemberReviewScope) { scope.SidecarId = NewId() },
		"another generation": func(scope *MemberReviewScope) { scope.Generation += 1 },
		"another member":     func(scope *MemberReviewScope) { scope.MemberId = NewId() },
		"no member":          func(scope *MemberReviewScope) { scope.MemberId = Id{} },
	} {
		scope := world.scope
		edit(&scope)
		for _, method := range []string{DaemonMethodMemberReviewPending, DaemonMethodMemberReviewNetworkDisclosures,
			DaemonMethodMemberReviewPersonalDisclosures, DaemonMethodMemberReviewAutoApprovals, DaemonMethodMemberReviewDevices} {
			err := world.call(t, method, &MemberReviewOpenParams{MemberReviewScope: scope, Mode: safetyApprovalModeAsk}, nil, nil)
			if !errors.Is(err, ErrMemberTeamScopeRefused) {
				t.Errorf("%s for %s: %v", method, name, err)
			}
		}
	}
}

// The daemon answers the cards the core reads, holds the review for its session alone, says when it no longer stands,
// and keeps no more than its count.
func TestMemberReviewDaemonPendingApprovals(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	if err := core.TrustFirstUse(scope.state.genesisChain[:]); err != nil {
		t.Fatal(err)
	}
	testHostAsDaemon(t, core)
	device := net.device("pending approval applicant", net.ownerMemberId)
	scope, err := core.captureDaemonMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatalf("the daemon's own follower gave no member scope: %v", err)
	}
	persistTestMemberPendingAlarms(t, scope, &sidecarApprovalRecord{
		ItemId: testConfigId("pending admission"), Kind: SidecarApprovalAdmission, SidecarId: &device.sidecarId,
		MemberId: &net.ownerMemberId, IdentityPublicKey: device.publicKey(),
	})
	direct, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	world := newTestMemberReviewWorldHolding(t, core, net.ownerMemberId, 2)
	open := func() *MemberReviewPendingReply {
		t.Helper()
		reply := &MemberReviewPendingReply{}
		if err := world.call(t, DaemonMethodMemberReviewPending, &MemberReviewOpenParams{MemberReviewScope: world.scope}, reply, nil); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	current := func(reviewId Id, edit func(call *DaemonCall)) error {
		return world.call(t, DaemonMethodMemberReviewCurrent, &MemberReviewParams{Network: world.scope.Network, Review: reviewId}, nil, edit)
	}
	first := open()
	if len(first.Authority) != 1 || first.AuthorityStatus != direct.AuthorityStatus || first.RecordStatus != direct.RecordStatus ||
		first.DirectoryStatus != direct.DirectoryStatus || first.Authority[0].SafetyNumber == "" ||
		first.Authority[0].SafetyNumber != direct.Authority[0].SafetyNumber ||
		!slices.Equal(first.Authority[0].Decisions, direct.Authority[0].Decisions) {
		t.Fatalf("the daemon's cards %+v differ from the core's %+v", first, direct)
	}
	if err := current(first.Review, nil); err != nil {
		t.Fatalf("a review that stands: %v", err)
	}
	if err := current(first.Review, func(call *DaemonCall) { call.SessionDone = make(chan struct{}) }); !errors.Is(err, ErrMemberReviewChanged) {
		t.Fatalf("another session's review: %v", err)
	}
	second, third := open(), open()
	if err := current(first.Review, nil); !errors.Is(err, ErrMemberReviewChanged) {
		t.Fatalf("a review past the session's count: %v", err)
	}
	if err := current(second.Review, nil); err != nil {
		t.Fatalf("the review before the newest: %v", err)
	}
	persistTestMemberPendingAlarms(t, scope)
	if err := current(third.Review, nil); !errors.Is(err, ErrMemberReviewChanged) {
		t.Fatalf("a review whose cards moved: %v", err)
	}
}

// The text a disclosure's act names on the wire.
func testMemberReviewShown(world *testMemberReviewWorld, reviewId Id, shown ComputeDisclosureShown) *MemberReviewShownParams {
	return &MemberReviewShownParams{Network: world.scope.Network, Review: reviewId, Id: shown.Id, Version: shown.Version,
		Revision: &shown.Revision, Locale: shown.Locale}
}

// An act names exactly the text its own review showed: any part of it changed, or left out, records nothing. Another
// review's id, an ended session and a review of another kind record nothing either.
func TestMemberReviewDaemonPersonalDisclosures(t *testing.T) {
	disclosures := newTestPersonalDisclosureWorld(t)
	testHostAsDaemon(t, disclosures.core)
	world := newTestMemberReviewWorld(t, disclosures.core, disclosures.memberId)
	reply := &MemberReviewDisclosuresReply{}
	if err := world.call(t, DaemonMethodMemberReviewPersonalDisclosures, &MemberReviewOpenParams{MemberReviewScope: world.scope, Locale: "en"}, reply, nil); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(reply.List.Disclosures, func(view *ComputeDisclosureView) bool { return view.Id == "inference:local" })
	if i < 0 {
		t.Fatalf("the daemon did not show the text: %+v", reply.List)
	}
	shown := testShownFromView(reply.List.Disclosures[i])
	for name, edit := range map[string]func(params *MemberReviewShownParams){
		"another id":       func(params *MemberReviewShownParams) { params.Id = "approvals:auto" },
		"another version":  func(params *MemberReviewShownParams) { params.Version += 1 },
		"another revision": func(params *MemberReviewShownParams) { params.Revision = new(shown.Revision + 1) },
		"no revision":      func(params *MemberReviewShownParams) { params.Revision = nil },
		"another locale":   func(params *MemberReviewShownParams) { params.Locale = "fr" },
		"no locale":        func(params *MemberReviewShownParams) { params.Locale = "" },
	} {
		params := testMemberReviewShown(world, reply.Review, shown)
		edit(params)
		for _, method := range []string{DaemonMethodMemberReviewPersonalDisclosureOpen, DaemonMethodMemberReviewPersonalDisclosureAck} {
			if err := world.call(t, method, params, nil, nil); !errors.Is(err, ErrDisclosureChanged) {
				t.Errorf("%s with %s: %v", method, name, err)
			}
		}
	}
	if err := world.call(t, DaemonMethodMemberReviewPersonalDisclosureAck, testMemberReviewShown(world, NewId(), shown), nil, nil); !errors.Is(err, ErrMemberReviewChanged) {
		t.Errorf("an unknown review: %v", err)
	}
	if err := world.call(t, DaemonMethodMemberReviewNetworkDisclosuresAck, testMemberReviewShown(world, reply.Review, shown), nil, nil); !errors.Is(err, ErrMemberReviewChanged) {
		t.Errorf("a personal review acknowledged for the network: %v", err)
	}
	if err := world.call(t, DaemonMethodMemberReviewAutoApprovalsSet, &MemberReviewParams{Network: world.scope.Network, Review: reply.Review}, nil, nil); !errors.Is(err, ErrMemberReviewChanged) {
		t.Errorf("a personal review saved as a mode: %v", err)
	}
	if posted := len(disclosures.server.postedStatements); posted != 0 {
		t.Fatalf("a refused act pushed %d statements", posted)
	}

	for _, method := range []string{DaemonMethodMemberReviewPersonalDisclosureOpen, DaemonMethodMemberReviewPersonalDisclosureAck} {
		if err := world.call(t, method, testMemberReviewShown(world, reply.Review, shown), nil, nil); err != nil {
			t.Fatalf("%s of the shown text: %v", method, err)
		}
	}
	if posted := len(disclosures.server.postedStatements); posted != 1 {
		t.Fatalf("the acknowledgment pushed %d statements, want one", posted)
	}
	again := &MemberReviewDisclosuresReply{}
	if err := world.call(t, DaemonMethodMemberReviewPersonalDisclosures, &MemberReviewOpenParams{MemberReviewScope: world.scope, Locale: "en"}, again, nil); err != nil {
		t.Fatal(err)
	}
	if view := again.List.Disclosures[i]; view.Acknowledged != shown.Version || !view.Covered || view.Changed {
		t.Fatalf("the text after its acknowledgment: %+v", view)
	}
	close(world.session)
	if err := world.call(t, DaemonMethodMemberReviewPersonalDisclosureAck, testMemberReviewShown(world, again.Review, shown), nil, nil); !errors.Is(err, ErrMemberReviewChanged) &&
		!errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("an act after its session ended: %v", err)
	}
}

// The network's acknowledgment over the daemon records exactly the text shown, and refuses any other.
func TestMemberReviewDaemonNetworkDisclosures(t *testing.T) {
	registerTestConfigAclCompiler(t)
	review := newTestNetworkDisclosureReview(t, false)
	testHostAsDaemon(t, review.core)
	world := newTestMemberReviewWorld(t, review.core, review.net.ownerMemberId)
	reply := &MemberReviewDisclosuresReply{}
	if err := world.call(t, DaemonMethodMemberReviewNetworkDisclosures, &MemberReviewOpenParams{MemberReviewScope: world.scope, Locale: "en"}, reply, nil); err != nil {
		t.Fatal(err)
	}
	if len(reply.List.Disclosures) == 0 {
		t.Fatal("the daemon showed no text")
	}
	shown := testShownFromView(reply.List.Disclosures[0])
	changed := testMemberReviewShown(world, reply.Review, shown)
	changed.Version += 1
	if err := world.call(t, DaemonMethodMemberReviewNetworkDisclosuresAck, changed, nil, nil); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("a version that was not shown: %v", err)
	}
	if review.ref.committed != nil {
		t.Fatal("a refused acknowledgment reached the config head")
	}
	if err := world.call(t, DaemonMethodMemberReviewNetworkDisclosuresAck, testMemberReviewShown(world, reply.Review, shown), nil, nil); err != nil {
		t.Fatal(err)
	}
	review.assertRecorded(shown, false)
	if err := world.call(t, DaemonMethodMemberReviewCurrent, &MemberReviewParams{Network: world.scope.Network, Review: reply.Review}, nil, nil); !errors.Is(err, ErrNetworkDisclosureRefused) {
		t.Fatalf("the review after the config moved: %v", err)
	}
}

// The proposed mode is saved from its review alone, once, on the vault version it was reviewed on.
func TestMemberReviewDaemonAutoApprovals(t *testing.T) {
	registerTestConfigAclCompiler(t)
	approvals, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`)
	server := newEvsTestPushServer(t, approvals.vault)
	server.know(MemberHarnessConfigPath)
	evs := approvals.core.EvsClient()
	evs.args.Gkm = newEvsTestWriteGkm()
	evs.args.Sign = approvals.core.Sign
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})
	world := newTestMemberReviewWorld(t, approvals.core, approvals.config.ownerMemberId)
	open := func(mode string) (*MemberReviewAutoApprovalsReply, error) {
		reply := &MemberReviewAutoApprovalsReply{}
		return reply, world.call(t, DaemonMethodMemberReviewAutoApprovals,
			&MemberReviewOpenParams{MemberReviewScope: world.scope, Locale: "en", Mode: mode}, reply, nil)
	}
	set := func(reviewId Id) (*MemberReviewAutoApprovalsSetReply, error) {
		reply := &MemberReviewAutoApprovalsSetReply{}
		return reply, world.call(t, DaemonMethodMemberReviewAutoApprovalsSet,
			&MemberReviewParams{Network: world.scope.Network, Review: reviewId}, reply, nil)
	}
	if _, err := open("sometimes"); !errors.Is(err, ErrHarnessConfigEdit) {
		t.Fatalf("a mode there is none of: %v", err)
	}
	ask, err := open(safetyApprovalModeAsk)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := open(safetyApprovalModeAuto)
	if err != nil {
		t.Fatal(err)
	}
	if ask.View.Preference != safetyApprovalModeAuto || ask.View.TargetMode != safetyApprovalModeAsk || stale.View.Disclosure == nil || !stale.View.Acknowledged {
		t.Fatalf("the views: %+v, %+v", ask.View, stale.View)
	}
	if reply, err := set(ask.Review); err != nil || !reply.Committed || len(server.postedStatements) != 1 {
		t.Fatalf("the reviewed mode: %+v, %v", reply, err)
	}
	if _, err := set(stale.Review); !errors.Is(err, ErrSafetyApprovalSettingsChanged) || len(server.postedStatements) != 1 {
		t.Fatalf("a mode reviewed on the older settings: %v", err)
	}
	if _, err := set(NewId()); !errors.Is(err, ErrMemberReviewChanged) {
		t.Fatalf("a review there is none of: %v", err)
	}
	now, err := open(safetyApprovalModeAsk)
	if err != nil || now.View.Preference != safetyApprovalModeAsk {
		t.Fatalf("the settings afterwards: %+v, %v", now.View, err)
	}
}

// The devices are the opening member's on verified admissions; a preview names an offer of one list, and a list that
// moved previews nothing.
func TestMemberReviewDaemonDevices(t *testing.T) {
	core, replica, net, _ := testMemberDeviceScope(t)
	target := net.device("same member's spare", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	testMemberDeviceCover(replica.follower.client)
	testHostAsDaemon(t, core)
	world := newTestMemberReviewWorld(t, core, net.ownerMemberId)
	opened := &MemberReviewDevicesReply{}
	if err := world.call(t, DaemonMethodMemberReviewDevices, &MemberReviewOpenParams{MemberReviewScope: world.scope}, opened, nil); err != nil {
		t.Fatal(err)
	}
	if opened.ActingSidecarId != net.owner.sidecarId {
		t.Fatal("the opening named another acting device")
	}
	list := &MemberReviewDevicesListReply{}
	if err := world.call(t, DaemonMethodMemberReviewDevicesList, &MemberReviewParams{Network: world.scope.Network, Review: opened.Review}, list, nil); err != nil {
		t.Fatal(err)
	}
	if len(list.Devices) != 2 || !list.Devices[0].This || list.Devices[1].SidecarId != target.sidecarId {
		t.Fatalf("the member's devices: %+v", list.Devices)
	}
	preview := func(edit func(params *MemberReviewDevicesPreviewParams)) (*MemberReviewDevicesPreviewReply, error) {
		params := &MemberReviewDevicesPreviewParams{Network: world.scope.Network, Review: list.Review, SidecarId: target.sidecarId, Reason: DeviceRevokeLost}
		if edit != nil {
			edit(params)
		}
		reply := &MemberReviewDevicesPreviewReply{}
		return reply, world.call(t, DaemonMethodMemberReviewDevicesPreview, params, reply, nil)
	}
	planned, err := preview(nil)
	if err != nil || planned.Refusal != nil || planned.Plan == nil || planned.Plan.SidecarId != target.sidecarId || planned.Plan.Reason != DeviceRevokeLost {
		t.Fatalf("the offered device's plan: %+v, %v", planned, err)
	}
	for name, refused := range map[string]struct {
		edit func(params *MemberReviewDevicesPreviewParams)
		code string
	}{
		"the acting device":   {edit: func(params *MemberReviewDevicesPreviewParams) { params.SidecarId = net.owner.sidecarId }, code: DeviceRevokeCodeSelf},
		"a device not listed": {edit: func(params *MemberReviewDevicesPreviewParams) { params.SidecarId = NewId() }, code: DeviceRevokeCodeNotOwn},
		"a loss with a time":  {edit: func(params *MemberReviewDevicesPreviewParams) { params.LostAtMs = 1 }, code: DeviceRevokeCodeSince},
	} {
		if reply, err := preview(refused.edit); err != nil || reply.Plan != nil || reply.Refusal == nil || reply.Refusal.Code != refused.code {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
	if _, err := preview(func(params *MemberReviewDevicesPreviewParams) { params.Review = opened.Review }); !errors.Is(err, ErrMemberReviewChanged) {
		t.Errorf("a preview on the opening: %v", err)
	}

	net.admitDevice(net.owner, net.device("a later device", net.ownerMemberId), 0)
	testMemberDeviceCover(core.ConfigFollower().client)
	for name, stands := range map[string]struct {
		reviewId Id
		want     error
	}{
		"the opening": {reviewId: opened.Review},
		"the list":    {reviewId: list.Review, want: ErrMemberReviewChanged},
		"the plan":    {reviewId: planned.Review, want: ErrMemberReviewChanged},
	} {
		if err := world.call(t, DaemonMethodMemberReviewCurrent, &MemberReviewParams{Network: world.scope.Network, Review: stands.reviewId}, nil, nil); !errors.Is(err, stands.want) {
			t.Errorf("%s after the config moved: %v", name, err)
		}
	}
}

// ur daemon holds no member replica: its team read answers from its own follower.
func TestDaemonTeamReadScopeOverTheDaemonsFollower(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: core.Identity().Generation}) {
		t.Fatal("the fixture could not start its enrollment")
	}
	testHostAsDaemon(t, core)
	identity := core.Identity()
	params, err := json.Marshal(&daemonTeamReadParams{Network: identity.NetworkId.String(), SidecarId: identity.SidecarId,
		Generation: identity.Generation, MemberId: net.ownerMemberId})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := DaemonTeamReadScopeMethod().Handler(t.Context(), &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: params, Network: identity.NetworkId.String(),
		NetworkId: identity.NetworkId, Sidecar: core,
	})
	if err != nil || reply == nil {
		t.Fatalf("the daemon's own member scope: %v, %v", reply, err)
	}
}

// Registered where a member replica stands, and no replica.
type testNoMemberReplica struct{}

func (self testNoMemberReplica) Close() {}

// The daemon's own follower stands for a member only where no replica is registered: a value that is no replica is
// refused, and so is a scope that was captured before one was registered.
func TestMemberTeamScopeRefusesAnotherReplicaForNone(t *testing.T) {
	core, replica, net, _ := newTestMemberTeamScope(t)
	testHostAsDaemon(t, core)
	scope, err := core.captureDaemonMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !scope.Current() {
		t.Fatalf("the daemon's own follower gave no member scope: %v", err)
	}
	for name, registered := range map[string]interface{ Close() }{
		"a value that is no replica": testNoMemberReplica{}, "a nil replica": (*MemberReplica)(nil), "a later replica": replica,
	} {
		core.memberReplica = registered
		if scope.Current() {
			t.Errorf("%s left the scope current", name)
		}
	}
	for name, registered := range map[string]interface{ Close() }{
		"a value that is no replica": testNoMemberReplica{}, "a nil replica": (*MemberReplica)(nil)} {
		core.memberReplica = registered
		if _, err := core.connectionStatusOwner(); !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("%s has an owner: %v", name, err)
		}
		if captured, err := core.captureDaemonMemberTeamScope(t.Context(), net.ownerMemberId); captured != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("%s gave a scope: %v", name, err)
		}
	}
	core.memberReplica = nil
	if !scope.Current() {
		t.Error("the scope ended with no replica registered")
	}
}

// A clock that each wait moves on by its timeout, calling waited first.
type testMemberReviewBusyClock struct {
	RealClock
	now    time.Time
	waited func()
}

func (self *testMemberReviewBusyClock) Now() time.Time {
	return self.now
}

func (self *testMemberReviewBusyClock) After(timeout time.Duration) <-chan time.Time {
	self.waited()
	self.now = self.now.Add(timeout)
	fired := make(chan time.Time, 1)
	fired <- self.now
	return fired
}

// A lock held for an instant doesn't refuse a person's act: the scope is read again until it is free. One held for good
// ends as busy, a refusal that lasts ends at once, and a caller that left is waited for no longer.
func TestMemberReviewScopeWaitsOutAHeldLock(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	identity := core.Identity()
	call := &DaemonCall{Sidecar: core, NetworkId: identity.NetworkId}
	params := &MemberReviewScope{
		Network: identity.NetworkId.String(), SidecarId: identity.SidecarId, Generation: identity.Generation, MemberId: net.ownerMemberId,
	}
	waits := 0
	clock := &testMemberReviewBusyClock{now: time.Unix(1700000000, 0), waited: func() {
		waits += 1
		if waits == 3 {
			core.memberReplicaLock.Unlock()
		}
	}}
	core.settings.Clock = clock

	core.memberReplicaLock.Lock()
	if scope, err := memberReviewScopeOf(t.Context(), call, params); err != nil || !scope.Current() || waits != 3 {
		t.Fatalf("a lock let go after 3 looks answered %v after %d", err, waits)
	}

	stranger := *params
	stranger.MemberId = testConfigId("unlisted team member")
	if _, err := memberReviewScopeOf(t.Context(), call, &stranger); !errors.Is(err, ErrMemberTeamScopeRefused) || errors.Is(err, ErrMemberTeamScopeBusy) || waits != 3 {
		t.Errorf("another member was answered %v after %d more looks", err, waits-3)
	}

	core.memberReplicaLock.Lock()
	defer core.memberReplicaLock.Unlock()
	start := clock.now
	if _, err := memberReviewScopeOf(t.Context(), call, params); !errors.Is(err, ErrMemberTeamScopeBusy) || clock.now.Sub(start) != memberReviewScopeBusyWait {
		t.Errorf("a lock held for good answered %v after %v", err, clock.now.Sub(start))
	}
	ctx, cancel := context.WithCancel(t.Context())
	clock.waited = cancel
	if _, err := memberReviewScopeOf(ctx, call, params); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that left was answered %v", err)
	}
}
