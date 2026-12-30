//go:build !sidecar_http && !ios_extension && !js

// BR5's re-file at §16.6's real gate (tls_publish_refile.go; QD-1867, QD-1868), on the listen gate world's sidecar,
// config log and ACL engine, as tls_publish_gate_test.go publishes there:
//
//   - a published name re-filed with a new audience waits for a person with a version-7 request naming its
//     predecessor, its publication and the predecessor's expiry, the listener and the predecessor serving meanwhile;
//     asked again with the member's decision it posts one GrantActivate, which retires the predecessor in the fold that
//     activates the successor, the listener staying as it was, and the publication names the successor; the same
//     re-file asked again files nothing, and the publication's end revokes the successor;
//   - turning visitors' paying off from ask says the endpoint's charges are to end until TlsChargesEnded records them
//     ended under the successor;
//   - a re-file that asks a person is answered by none of the rules, evidence and classifiers that would say yes, and
//     opens nothing without them;
//   - a name this device does not publish, a publication under a standing grant, and fields no publish takes are
//     refused, filing nothing, and so is a re-file of a device whose person is suspended.
//
// Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A published name re-filed with a new audience replaces its grant in one transition at the real gate (the file
// header's first case).
func TestTlsRefileReplacesThePublicationsGrantInOneTransition(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	settings.Decision = world.decision(world.pendingRequest(err))
	published, err := publisher.publish(t.Context(), settings)
	if err != nil || len(published.GrantId) == 0 {
		t.Fatalf("the publish: %+v, %v", published, err)
	}
	predecessor := published.GrantId

	refile := &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembersDevice}
	_, err = publisher.refile(t.Context(), refile)
	request := world.pendingRequest(err)
	action := request.Action.Action
	if action.GetVersion() != canonicalActionVersionTlsRefile || !bytes.Equal(action.GetPredecessorGrantId(), predecessor) ||
		len(action.GetPublishGeneration()) != canonicalActionPublishGenerationByteCount ||
		action.GetExpiresMillis() != published.Expires.UnixMilli() || action.GetHost() != "blog" {
		t.Fatalf("the re-file's action: %+v", action)
	}
	// while the approval waits the predecessor serves, and nothing more is posted or listened on
	if state := world.engine.State(); state.grantRule(predecessor) == nil {
		t.Fatal("the predecessor left the engine before the decision")
	}
	if types := world.api.postedTypes(t); len(types) != 1 || len(backend.serves()) != 1 {
		t.Fatalf("before the decision: posted %v, %d listens", types, len(backend.serves()))
	}

	refile.Decision = world.decision(request)
	result, err := publisher.refile(t.Context(), refile)
	if err != nil {
		t.Fatalf("the approved re-file: %v (the log's last verdict %+v)", err, world.net.verdicts[world.net.n])
	}
	successor := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
	if !bytes.Equal(result.Publish.GrantId, successor[:]) || result.Publish.Audience != TlsPublishAudienceMembersDevice ||
		result.ChargesToEnd || !result.Publish.Expires.Equal(published.Expires) {
		t.Errorf("the result: %+v", result.Publish)
	}
	state := world.engine.State()
	if state.grantRule(successor[:]) == nil || state.grantRule(predecessor) != nil {
		t.Error("the engine does not hold the successor alone")
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_ACTIVATE}) {
		t.Errorf("posted %v", types)
	}
	if serves := backend.serves(); len(serves) != 1 {
		t.Errorf("the re-file listened again: %d listens", len(serves))
	}
	if listed := publisher.list(); len(listed) != 1 || !bytes.Equal(listed[0].GrantId, successor[:]) {
		t.Errorf("the publication lists %+v", listed)
	}

	// what the publication has already files nothing
	filed := world.approvals.filedCount()
	again, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembersDevice})
	if err != nil || !bytes.Equal(again.Publish.GrantId, successor[:]) || world.approvals.filedCount() != filed {
		t.Errorf("the same re-file again: %+v, %v, %d filed beside %d", again, err, world.approvals.filedCount(), filed)
	}
	if err := publisher.unpublish(t.Context(), "blog", 0, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if types := world.api.postedTypes(t); len(types) != 3 || types[2] != bridge.SignedType_SIGNED_GRANT_REVOKE {
		t.Errorf("the end posted %v", types)
	}
}

// Turning visitors' paying off from ask says the endpoint's charges are to end, in its answer and in the publication's
// list, until they are recorded ended under the successor or paying is turned on again; a record under another grant
// changes nothing.
func TestTlsRefileOffSaysTheChargesAreToEnd(t *testing.T) {
	world, publisher, _, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target, VisitorPays: TlsPublishVisitorPaysAsk}
	_, err := publisher.publish(t.Context(), settings)
	settings.Decision = world.decision(world.pendingRequest(err))
	published, err := publisher.publish(t.Context(), settings)
	if err != nil || published.VisitorPays != TlsPublishVisitorPaysAsk {
		t.Fatalf("the publish: %+v, %v", published, err)
	}

	refile := &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers, VisitorPays: TlsPublishVisitorPaysOff}
	_, err = publisher.refile(t.Context(), refile)
	refile.Decision = world.decision(world.pendingRequest(err))
	result, err := publisher.refile(t.Context(), refile)
	if err != nil || !result.ChargesToEnd || result.Publish.VisitorPays != TlsPublishVisitorPaysOff || result.Port != 443 ||
		len(result.Publish.ServerNames) == 0 {
		t.Fatalf("the off re-file: %+v, %v", result, err)
	}
	// asked again before the charges are ended, it says so again
	again, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers})
	if err != nil || !again.ChargesToEnd {
		t.Fatalf("asked again: %+v, %v", again, err)
	}
	if listed := publisher.list(); len(listed) != 1 || !listed[0].ChargesToEnd {
		t.Errorf("the publication lists %+v before the charges are ended", listed)
	}
	if err := publisher.chargesEnded("blog", 0, published.GrantId); err != nil {
		t.Fatal(err)
	}
	if again, _ := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers}); !again.ChargesToEnd {
		t.Error("a record under the predecessor ended the successor's charges")
	}
	if err := publisher.chargesEnded("blog", 443, result.Publish.GrantId); err != nil {
		t.Fatal(err)
	}
	if again, _ := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers}); again.ChargesToEnd {
		t.Error("the charges are still to end once recorded ended")
	}
	if listed := publisher.list(); len(listed) != 1 || listed[0].ChargesToEnd {
		t.Errorf("the publication lists %+v once they are", listed)
	}
	if err := publisher.chargesEnded("other", 0, result.Publish.GrantId); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("a record for a name not published: %v", err)
	}

	// paying turned on again leaves nothing to end
	approved := func(visitorPays string) *TlsRefileResult {
		t.Helper()
		settings := &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers, VisitorPays: visitorPays}
		_, err := publisher.refile(t.Context(), settings)
		settings.Decision = world.decision(world.pendingRequest(err))
		result, err := publisher.refile(t.Context(), settings)
		if err != nil {
			t.Fatalf("the re-file to %s: %v", visitorPays, err)
		}
		return result
	}
	if on := approved(TlsPublishVisitorPaysAsk); on.ChargesToEnd {
		t.Error("charges are to end while visitors pay")
	}
	if off := approved(TlsPublishVisitorPaysOff); !off.ChargesToEnd {
		t.Error("the second off says no charges are to end")
	}
	if on := approved(TlsPublishVisitorPaysRequired); on.ChargesToEnd || publisher.list()[0].ChargesToEnd {
		t.Error("the charges are still to end once visitors pay again")
	}
}

// A name this device does not publish, a publication under a standing grant, and fields no publish takes are refused,
// filing nothing.
func TestTlsRefileRefusesWhatNoRefileTakes(t *testing.T) {
	world, publisher, _, _, target := newTlsPublishGateTest(t)
	if _, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembers}); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("a name not published: %v", err)
	}
	world.publishStanding("www", 0)
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "www", Target: target}); err != nil {
		t.Fatalf("the standing publish: %v", err)
	}
	if _, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "www", Audience: TlsPublishAudienceMembersDevice}); !errors.Is(err, ErrTlsRefileRefused) {
		t.Errorf("a standing publication: %v", err)
	}
	for name, refused := range map[string]*TlsRefileSettings{
		"no audience":            {Host: "www"},
		"an unknown visitors'":   {Host: "www", Audience: TlsPublishAudienceMembers, VisitorPays: "sometimes"},
		"visitors pay on public": {Host: "www", Audience: TlsPublishAudiencePublic, VisitorPays: TlsPublishVisitorPaysAsk},
		"open routes on link":    {Host: "www", Audience: TlsPublishAudienceLink, OpenRoutes: true},
		"another port":           {Host: "www", Port: 22, Audience: TlsPublishAudienceMembers},
	} {
		if _, err := publisher.refile(t.Context(), refused); !errors.Is(err, ErrTlsPublishInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// its listener closed, so the publication is over though nobody ended it here
	if err := publisher.publishes["tls/443/www"].endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "www", Audience: TlsPublishAudienceMembersDevice}); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("a publication that is over: %v", err)
	}
	if world.approvals.filedCount() != 0 {
		t.Errorf("%d requests filed", world.approvals.filedCount())
	}
}

// A device whose person is suspended starts no re-file, whether or not the log would take it from the device.
func TestTlsRefileOfASuspendedPersonsDeviceIsRefused(t *testing.T) {
	world := newAclGrantFileWorld(t)
	cast, fixture := world.cast, world.cast.fixture
	// a Suspend of a person stops the devices whose rows name them (configRowSuspended)
	fixture.admission(cast.laptop).Row.MemberId = cast.member.Bytes()
	grantId := world.publishActivate.GetGrantId()
	start := func() error {
		_, _, err := tlsRefilePredecessorAt(fixture.state(t), cast.laptop, aclGrantFileSocket, grantId, aclTestNow)
		return err
	}
	if err := start(); err != nil {
		t.Fatalf("CONTROL FAILED: nobody suspended: %v", err)
	}
	fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: cast.member.Bytes(), SuspendId: aclTestSuspendId("the publisher's person")})
	if _, err := fixture.state(t).tlsPublishRefilePredecessor(cast.laptop, aclGrantFileSocket, grantId, aclTestNow.UnixMilli()); err != nil {
		t.Errorf("the log before team_roles counts the person's Suspend: %v", err)
	}
	if err := start(); !errors.Is(err, ErrTlsRefileRefused) {
		t.Errorf("a suspended person's device starts a re-file: %v", err)
	}
}

// A classifier that says yes to all it is asked.
type testTlsRefileAuto struct {
	world *testListenGateWorld
	asked int
}

func (self *testTlsRefileAuto) AutoVerdict(ctx context.Context, args *ApprovalAutoArgs) ([]byte, error) {
	self.asked += 1
	return []byte("yes"), nil
}

func (self *testTlsRefileAuto) AutoDecision(ctx context.Context, args *ApprovalAutoArgs, verdict []byte) ([]byte, error) {
	return proto.Marshal(self.world.decision(args.Request))
}

func (self *testTlsRefileAuto) Declined(ctx context.Context, request *StoredApprovalRequest) {}

// Who said yes to a name for members said nothing of another audience. A change that asks a person waits for them,
// whatever else would say yes: the evidence that decides the same change where nobody is to be asked, a classifier, and
// a rule of the network by which the name may have that audience. To strangers no member's own yes opens a name at all:
// what anyone may reach is an admin's to approve (QD-1506).
func TestTlsRefileThatAsksAPersonIsAnsweredByNoRule(t *testing.T) {
	world, publisher, _, _, target := newTlsPublishGateTest(t)
	gate, err := world.sidecar.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	publish := func(host string) *TlsPublishResult {
		t.Helper()
		world.publishRequests(host)
		settings := &TlsPublishSettings{Host: host, Target: target, asksPerson: true}
		_, err := publisher.publish(t.Context(), settings)
		settings.Decision = world.decision(world.pendingRequest(err))
		published, err := publisher.publish(t.Context(), settings)
		if err != nil || published.Audience != TlsPublishAudienceMembers || len(published.GrantId) == 0 {
			t.Fatalf("%s: %+v, %v", host, published, err)
		}
		return published
	}
	publish("strangers")
	publish("open")
	published := publish("blog")
	auto := &testTlsRefileAuto{world: world}
	evidence := 0
	gate.auto = auto
	gate.harness = approvalHarnessFunc(func(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest) ([]byte, error) {
		evidence += 1
		return proto.Marshal(world.decision(request))
	})
	refusal := &SpendRefusal{}
	if _, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "strangers", Audience: TlsPublishAudiencePublic}); !errors.As(err, &refusal) || refusal.Code != SpendRefusalQuorum || evidence != 1 {
		t.Fatalf("a member's own yes to strangers: %v, %d", err, evidence)
	}
	for _, listed := range publisher.list() {
		if listed.Audience != TlsPublishAudienceMembers {
			t.Fatalf("a refused change opened a name: %+v", listed)
		}
	}
	// where nobody is to be asked, that evidence is a yes to what a member may approve
	if opened, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "open", Audience: TlsPublishAudienceMembersDevice}); err != nil || opened.Publish.Audience != TlsPublishAudienceMembersDevice || evidence != 2 {
		t.Fatalf("%+v, %v, %d", opened, err, evidence)
	}

	asked := &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembersDevice, asksPerson: true,
		said: &approvalName{host: "blog.acme.example.net", port: 8080, service: "vite"}}
	postCount := world.api.postCount()
	members := func(what string) {
		t.Helper()
		listed := publisher.list()
		index := slices.IndexFunc(listed, func(result *TlsPublishResult) bool { return bytes.Equal(result.GrantId, published.GrantId) })
		if index < 0 || listed[index].Audience != TlsPublishAudienceMembers || world.engine.State().grantRule(published.GrantId) == nil ||
			world.api.postCount() != postCount || evidence != 2 || auto.asked != 0 {
			t.Fatalf("%s: %+v, %d posted, evidence %d, classifier %d", what, listed, world.api.postCount()-postCount, evidence, auto.asked)
		}
	}
	_, err = publisher.refile(t.Context(), asked)
	request := world.pendingRequest(err)
	if request.Request.GetSummary() != asked.said.summary() {
		t.Fatalf("the request says %q", request.Request.GetSummary())
	}
	members("the evidence and the classifier")
	world.publishStanding("blog", protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE)
	if result, err := publisher.refile(t.Context(), asked); err == nil {
		t.Fatalf("a rule opened the name: %+v", result.Publish)
	}
	members("a rule that stands")
}

// The person's own yes to the change is taken, once, and a call whose answer was lost asks nobody again. A yes is one to
// the program that the request named: with another one on the port the person is asked again, whether that request waits,
// was approved or is over.
func TestTlsRefileThatAsksAPersonTakesTheirYes(t *testing.T) {
	world, publisher, _, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target, Expires: 3 * 24 * time.Hour}
	_, err := publisher.publish(t.Context(), settings)
	settings.Decision = world.decision(world.pendingRequest(err))
	if _, err := publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	asked := &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudienceMembersDevice, asksPerson: true,
		said: &approvalName{host: "blog.acme.example.net", port: 8080, service: "vite"}}
	_, err = publisher.refile(t.Context(), asked)
	request := world.pendingRequest(err)
	again := func(what string, service string) {
		t.Helper()
		posted := world.api.postCount()
		asked.said = &approvalName{host: asked.said.host, port: 8080, service: service}
		_, err := publisher.refile(t.Context(), asked)
		next := world.pendingRequest(err)
		if next.ApprovalId() == request.ApprovalId() || next.Request.GetSummary() != asked.said.summary() || world.api.postCount() != posted ||
			publisher.list()[0].Audience != TlsPublishAudienceMembers {
			t.Fatalf("%s: %q, %d posted", what, next.Request.GetSummary(), world.api.postCount()-posted)
		}
		request = next
	}
	again("one that waits", "nginx")
	gate, err := world.sidecar.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	decided, err := proto.Marshal(world.decision(request))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Inbox().Receive(t.Context(), decided); err != nil {
		t.Fatal(err)
	}
	again("one that was approved", "caddy")
	// the log's time goes with the device's, or it refuses the grant as one of the future
	world.advance(time.UnixMilli(request.Request.GetNotAfterMillis()).Sub(world.clock.Now()) + time.Second)
	again("one that is over", "vite")
	filed := world.approvals.filedCount()
	asked.Decision = world.decision(request)
	result, err := publisher.refile(t.Context(), asked)
	if err != nil || result.Publish.Audience != TlsPublishAudienceMembersDevice {
		t.Fatalf("%+v, %v", result, err)
	}
	if again, err := publisher.refile(t.Context(), asked); err != nil || !bytes.Equal(again.Publish.GrantId, result.Publish.GrantId) || world.approvals.filedCount() != filed {
		t.Fatalf("%+v, %v, %d filed", again, err, world.approvals.filedCount()-filed)
	}
}
