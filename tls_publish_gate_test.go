//go:build !sidecar_http && !ios_extension && !js

// §13.10's publish at §16.6's real gate (tls_publish.go's step 2 and 3; §16.6's grant row, I-8, AU4): on the listen
// gate world's sidecar, config log and ACL engine, the publish's grant built and confirmed by the production pieces
// (AclGrantFiler, and sidecarTlsPublishBackend's grant effect with its awaitGrant over a config the test holds), and
// behind the publish the world's own tls/ listen, which asks its own grant at the same gate. The names, the
// certificate and the probe's target are scripted.
//
//   - a publish under a requests rule waits for a person, and asked again later presents the action its request was
//     filed with, though the rule's expiry moved on with the clock, so the member's decision is what the publish asked
//     again spends: one GrantActivate, the result naming its grant and the request's expiry;
//   - that publish's use is done only once the engine holds the grant: the listen behind it does not run while its
//     GrantActivate has not reached the engine, and runs on the grant once it has, passing the gate on it with no
//     decision of the publish's, filing nothing and posting nothing more;
//   - a grant the engine does not hold within the wait answers unavailable and listens on nothing, and the same publish
//     asked again once the engine holds it completes, naming that grant, with no second GrantActivate;
//   - a publish no requests rule takes passes on a standing grant that gives its audience, filing and posting nothing,
//     its result naming no grant and no expiry, and a publish to another audience than the standing grant gives is
//     refused, filing nothing;
//   - a publish that passes under the grant an earlier daemon's publish left names that grant and its end, so its
//     unpublish revokes it, and one under a standing rule that never ends names no end;
//   - a raw link's standing rule, which names its key's pin, passes the publish of a daemon started again after the
//     certificate's end, on the same key and the same file, and so it does after its listener ended, after the rule was
//     gone for a while and after an unpublish; a raw link's key that no grant names any more gives way;
//   - a publish whose fields differ from those a stopped daemon published the name with, a raw link's key that was lost
//     among them, revokes that publish's grant once its own stands, so the front holds one grant again, and leaves the
//     grants of other names alone.
//
// Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's verified config as a publish's awaitGrant waits on it: at a position the log holds, the log's state is
// installed in the world's engine, as the follower installs it before the position shows (acl_follow.go). Held, it
// first tells the test it waits and takes its answer from release.
type tlsPublishGateConfig struct {
	world   *testListenGateWorld
	hold    bool
	waiting chan uint64
	release chan error
}

func (self *tlsPublishGateConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	if self.hold {
		select {
		case self.waiting <- n:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		select {
		case err := <-self.release:
			if err != nil {
				return nil, err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	state := self.world.net.log.State()
	if state.Pin().GetVersion() < n {
		return nil, fmt.Errorf("the log holds %d, not %d", state.Pin().GetVersion(), n)
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	if err := self.world.engine.Install(acl, nil); err != nil {
		return nil, err
	}
	return state, nil
}

// One listen the publish ran: its settings, whether the engine let the host listen on the name as it began, and its
// answer.
type tlsPublishGateServe struct {
	settings  *SocketListenSettings
	engineHad bool
	err       error
}

// The publish's listener, which says once it closed, as the front on it does.
type tlsPublishGateEndpoint struct {
	*SocketListener
}

// Whether the listener closed.
func (self *tlsPublishGateEndpoint) isClosed() bool {
	select {
	case <-self.closed:
		return true
	default:
		return false
	}
}

// What a publish runs on at the real gate (the file header).
type tlsPublishGateBackend struct {
	world     *testListenGateWorld
	grants    *AclGrantFiler
	sidecar   *sidecarTlsPublishBackend
	directory string
	// what the certificate comes to
	certificateErr error
	// what a test makes of the endpoint, nil for itself
	wrap func(endpoint tlsPublishEndpoint) tlsPublishEndpoint

	stateLock sync.Mutex
	served    []*tlsPublishGateServe
}

func (self *tlsPublishGateBackend) identity() (Id, Id, error) {
	return self.world.net.networkId, self.world.hostId, nil
}

func (self *tlsPublishGateBackend) names(ctx context.Context) (*TlsCertNames, error) {
	return &TlsCertNames{Root: tlsCertTestRoot, Label: tlsCertTestLabel}, nil
}

func (self *tlsPublishGateBackend) clientNames() ([]string, error) {
	return []string{}, nil
}

func (self *tlsPublishGateBackend) grantAction(ctx context.Context, base *protocol.CanonicalAction, request *AclGrantRequest, now time.Time) (*StoredCanonicalAction, error) {
	return self.grants.Action(ctx, base, request, now)
}

// The production grant effect, confirming its grant in the engine (AclGrantFiler.awaitGrant).
func (self *tlsPublishGateBackend) grantEffect(action *StoredCanonicalAction) SidecarEffect {
	return self.sidecar.grantEffect(action)
}

func (self *tlsPublishGateBackend) standingGrant(action *StoredCanonicalAction, now time.Time) bool {
	return self.world.engine.ActiveGrant(action, self.world.hostId, now)
}

func (self *tlsPublishGateBackend) priorGrant(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id, now time.Time) ([]byte, bool) {
	return self.sidecar.priorGrant(action, detail, runId, agentId, now)
}

func (self *tlsPublishGateBackend) withdraw(ctx context.Context, approvalId Id) error {
	return self.sidecar.withdraw(ctx, approvalId)
}

func (self *tlsPublishGateBackend) authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.sidecar.Authorize(ctx, action, decision)
}

func (self *tlsPublishGateBackend) ensureCertificate(ctx context.Context) error {
	return self.certificateErr
}

func (self *tlsPublishGateBackend) daemonPorts() []int {
	return nil
}

func (self *tlsPublishGateBackend) planLongest(ctx context.Context) time.Duration {
	return 0
}

func (self *tlsPublishGateBackend) recordProbeRefusal(refusal TlsProbeRefusal) {
}

// The world's own tls/ listen on the name, at the same gate, as Sidecar.Listen runs it.
func (self *tlsPublishGateBackend) serve(ctx context.Context, target *TlsFrontTarget, settings *SocketListenSettings) (tlsPublishEndpoint, error) {
	engineHad := false
	if state := self.world.engine.State(); state != nil {
		engineHad = state.MayListen(AclSidecarSubject(self.world.hostId), AclSocketName{PublicName: target.Name}, self.world.clock.Now()).Allowed
	}
	parsed, err := ParseSocketAddress(target.Name)
	if err != nil {
		return nil, err
	}
	listener, err := self.world.component.listen(ctx, parsed, settings, false)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.served = append(self.served, &tlsPublishGateServe{settings: settings, engineHad: engineHad, err: err})
	}()
	if err != nil {
		return nil, err
	}
	if self.wrap != nil {
		return self.wrap(listener), nil
	}
	return &tlsPublishGateEndpoint{SocketListener: listener}, nil
}

func (self *tlsPublishGateBackend) revokeGrant(ctx context.Context, grantId []byte, origin SidecarActOrigin) error {
	return self.grants.Revoke(ctx, grantId, origin, nil)
}

func (self *tlsPublishGateBackend) supersededGrants(action *protocol.CanonicalAction, now time.Time) [][]byte {
	return self.world.engine.State().tlsPublishSupersededGrants(self.world.hostId, action, now.UnixMilli())
}

func (self *tlsPublishGateBackend) publishGrant(action *protocol.CanonicalAction, now time.Time) ([]byte, int64, bool) {
	return tlsPublishGrantAt(self.world.engine.State(), self.world.hostId, action, now)
}

func (self *tlsPublishGateBackend) linkKeyGrants(name string, spkiSha256 []byte, now time.Time) [][]byte {
	return self.world.engine.State().tlsPublishLinkKeyGrants(self.world.hostId, name, spkiSha256, now.UnixMilli())
}

// A re-file's precondition and cutover at the world's engine, as sidecarTlsPublishBackend reads its filer's.
func (self *tlsPublishGateBackend) refilePredecessor(name string, grantId []byte, now time.Time) (int64, protocol.AclVisitorPays, error) {
	return tlsRefilePredecessorAt(self.world.engine.State(), self.world.hostId, name, grantId, now)
}

// What this device still has to file of a grant, filed, and then the log's state in the world's engine, as the follower's
// read of the log leaves it.
func (self *tlsPublishGateBackend) catchUp(ctx context.Context) error {
	if err := self.world.sidecar.postPendingGrants(ctx); err != nil {
		return err
	}
	state, err := self.world.net.log.State().Acl()
	if err != nil {
		return err
	}
	return self.world.engine.Install(state, nil)
}

func (self *tlsPublishGateBackend) grantStands(grantId []byte, now time.Time) bool {
	return self.grants.grantStands(grantId, now)
}

func (self *tlsPublishGateBackend) refileCurrent(successor []byte, predecessor []byte, now time.Time) bool {
	return tlsRefileCurrentAt(self.world.engine.State(), successor, predecessor, now)
}

func (self *tlsPublishGateBackend) clientCertificateDirectory() (string, error) {
	return self.directory, nil
}

func (self *tlsPublishGateBackend) now() time.Time {
	return self.world.clock.Now()
}

// The listens run so far.
func (self *tlsPublishGateBackend) serves() []*tlsPublishGateServe {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.served)
}

// A publisher on the listen gate world's real gate (the file header), its config, and a local service to publish.
func newTlsPublishGateTest(t *testing.T) (*testListenGateWorld, *tlsPublisher, *tlsPublishGateBackend, *tlsPublishGateConfig, string) {
	t.Helper()
	world := newTestListenGateWorld(t)
	grants := NewAclGrantFiler(world.sidecar, world.engine)
	// the daemon registers the publish kind's Lookup beside its tls component (cli's daemon_desktop_tls.go)
	t.Cleanup(world.sidecar.RegisterEffectLookup(SidecarActionPublish, grants.Lookup))
	config := &tlsPublishGateConfig{world: world, waiting: make(chan uint64, 1), release: make(chan error, 1)}
	backend := &tlsPublishGateBackend{
		world: world, grants: grants, directory: t.TempDir(),
		sidecar: &sidecarTlsPublishBackend{sidecar: world.sidecar, args: &TlsPublishArgs{Grants: grants, Config: config}},
	}
	target := newTlsProbeTestTarget(t, "<html><head><title>A blog</title></head></html>")
	return world, newTlsPublisher(backend, nil), backend, config, target
}

// A requests rule by which members ask to publish host on 443, which the requester's own member approves; its id.
func (self *testListenGateWorld) publishRequests(host string) []byte {
	self.t.Helper()
	ruleId := testConfigId("publish gate requests " + host).Bytes()
	self.net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = append(rows.Requests, &protocol.AclRequestRule{
			RuleId:        ruleId,
			SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:       []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}},
			Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH), uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
			ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()},
		})
	})
	self.install()
	return ruleId
}

// A document rule letting members publish host on 443 to audience over http, a standing name, installed.
func (self *testListenGateWorld) publishStanding(host string, audience protocol.AclAudience) {
	self.t.Helper()
	self.net.withAclRows(func(rows *protocol.AclRows) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId:   testConfigId("publish gate standing " + host).Bytes(),
			SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:  []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}},
			Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH), uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
			Audience: audience,
		})
	})
	self.install()
}

// A document rule letting members publish host on 443 as a raw link to the client key pin names, a standing name,
// installed. Answers what takes the rule out of the document again.
func (self *testListenGateWorld) publishStandingRawLink(host string, pin []byte) (withdraw func()) {
	self.t.Helper()
	ruleId := testConfigId("publish gate standing raw link " + host).Bytes()
	self.net.withAclRows(func(rows *protocol.AclRows) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId:         ruleId,
			SrcAtoms:       [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:        []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}},
			Actions:        []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH), uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
			Audience:       protocol.AclAudience_ACL_AUDIENCE_LINK,
			AppMode:        protocol.AclAppMode_ACL_APP_MODE_RAW,
			LinkSpkiSha256: pin,
		})
	})
	self.install()
	return func() {
		self.t.Helper()
		self.net.withAclRows(func(rows *protocol.AclRows) {
			rows.Rules = slices.DeleteFunc(rows.Rules, func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), ruleId) })
		})
		self.install()
	}
}

// The member's approval of request from its consented laptop, one use, as a caller holding it hands it in.
func (self *testListenGateWorld) decision(request *StoredApprovalRequest) *bridge.Signed {
	self.t.Helper()
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	return testSpendSignedBy(self.t, self.laptop.sidecarId, self.laptop.key, &protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   self.member.Bytes(),
		Channel:            uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin:            self.net.log.State().Pin(),
		Version:            1,
	})
}

// A publish under a requests rule waits, asked again presents its request's action, and spends the member's decision,
// handed in with it, into one GrantActivate; the listen behind it runs on the grant, which the engine holds by then,
// with no decision of the publish's, filing nothing and posting nothing more.
func TestTlsPublishAskedAgainAfterApprovalSpendsIt(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	ruleId := world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	request := world.pendingRequest(err)
	action := request.Action.Action
	if action.GetKind() != uint32(SidecarActionPublish) || !bytes.Equal(action.GetRuleId(), ruleId) || action.GetHost() != "blog" ||
		action.GetExpiresMillis() != world.clock.Now().Add(time.Duration(aclRequestDefaultExpiryMs)*time.Millisecond).UnixMilli() {
		t.Fatalf("the request's action: %+v", action)
	}

	// asked again a minute on, the publish presents the action its request was filed with, filing nothing more
	world.advance(time.Minute)
	_, err = publisher.publish(t.Context(), settings)
	if again := world.pendingRequest(err); again.ApprovalId() != request.ApprovalId() {
		t.Fatalf("the publish asked again filed %s beside %s", again.ApprovalId(), request.ApprovalId())
	}
	if world.approvals.filedCount() != 1 || world.api.postCount() != 0 || len(backend.serves()) != 0 {
		t.Fatalf("%d requests filed, %d statements posted, %d listens before the decision", world.approvals.filedCount(), world.api.postCount(), len(backend.serves()))
	}

	settings.Decision = world.decision(request)
	result, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatalf("the approved publish: %v (the log's last verdict %+v)", err, world.net.verdicts[world.net.n])
	}
	grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
	if !bytes.Equal(result.GrantId, grantId[:]) || !result.Expires.Equal(time.UnixMilli(action.GetExpiresMillis()).UTC()) {
		t.Errorf("the result: grant %x, expires %s", result.GrantId, result.Expires)
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE}) {
		t.Errorf("the publish and its listen posted %v", types)
	}
	serves := backend.serves()
	if len(serves) != 1 || serves[0].err != nil || !serves[0].engineHad || serves[0].settings.Decision != nil {
		t.Fatalf("the listen behind the publish: %+v", serves)
	}
	if world.approvals.filedCount() != 1 {
		t.Errorf("the listen filed a request of its own: %d filed", world.approvals.filedCount())
	}
	page := testSocketAwait(t, world.service.pages, "the publish's page")
	if registration := page.Registrations[0]; registration.Name != "tls/443/blog" || registration.Protocol != "tls" {
		t.Errorf("the registration %+v", registration)
	}
}

// The listen behind an approved publish waits for the grant: while its GrantActivate has not reached the engine the
// publish's use is not done and nothing listens; once the engine holds it, the listen runs on it.
func TestTlsPublishListenWaitsForItsGrant(t *testing.T) {
	world, publisher, backend, config, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	request := world.pendingRequest(err)
	world.approve(request)
	grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())

	config.hold = true
	type answer struct {
		result *TlsPublishResult
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		result, err := publisher.publish(context.Background(), settings)
		answered <- answer{result: result, err: err}
	}()
	position := <-config.waiting
	// the GrantActivate is in the log at the receipt's position, and not yet in the engine: nothing listens
	if logPin := world.net.log.State().Pin().GetVersion(); position == 0 || logPin < position {
		t.Fatalf("the publish waits for position %d with the log at %d", position, logPin)
	}
	if state := world.engine.State(); state.grantRule(grantId[:]) != nil {
		t.Fatal("the engine held the grant before the wait answered")
	}
	if serves := backend.serves(); len(serves) != 0 {
		t.Fatalf("%d listens ran before the grant reached the engine", len(serves))
	}
	select {
	case got := <-answered:
		t.Fatalf("the publish answered before the grant reached the engine: %v", got.err)
	default:
	}
	config.release <- nil
	got := <-answered
	if got.err != nil || !bytes.Equal(got.result.GrantId, grantId[:]) {
		t.Fatalf("the publish once its grant was in the engine: %+v, %v", got.result, got.err)
	}
	if serves := backend.serves(); len(serves) != 1 || serves[0].err != nil || !serves[0].engineHad {
		t.Fatalf("the listen behind the publish: %+v", serves)
	}
	if world.api.postCount() != 1 || world.approvals.filedCount() != 1 {
		t.Errorf("%d statements posted, %d requests filed", world.api.postCount(), world.approvals.filedCount())
	}
}

// A grant the engine does not hold within the wait answers unavailable and listens on nothing; the same publish asked
// again once the engine holds it completes on that grant, naming it, with no second GrantActivate.
func TestTlsPublishGrantNotInTheEngineAnswersUnavailable(t *testing.T) {
	world, publisher, backend, config, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	request := world.pendingRequest(err)
	world.approve(request)
	grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())

	config.hold = true
	config.release <- context.DeadlineExceeded
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Fatalf("a grant not in the engine: %v", err)
	}
	<-config.waiting
	if serves := backend.serves(); len(serves) != 0 || len(publisher.list()) != 0 {
		t.Fatalf("a publish whose grant is not in the engine listened: %+v", serves)
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE}) {
		t.Fatalf("the spend posted %v", types)
	}

	// the engine catches up, and the same publish asked again completes, the gate passing it on the grant it activated
	config.hold = false
	world.install()
	result, err := publisher.publish(t.Context(), settings)
	if err != nil || !bytes.Equal(result.GrantId, grantId[:]) {
		t.Fatalf("the publish asked again: %+v, %v", result, err)
	}
	if world.api.postCount() != 1 || world.approvals.filedCount() != 1 {
		t.Errorf("%d statements posted, %d requests filed", world.api.postCount(), world.approvals.filedCount())
	}
	if serves := backend.serves(); len(serves) != 1 || serves[0].err != nil {
		t.Errorf("the listen behind the publish: %+v", serves)
	}
	// its end revokes the grant it names
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE}) {
		t.Errorf("the publish's end posted %v", types)
	}
}

// A publish no requests rule takes passes on a standing grant that gives its audience, filing and posting nothing, its
// result naming no grant and no expiry, and its listen running on the same standing grant; a publish to another
// audience than the standing grant gives is refused, filing nothing.
func TestTlsPublishStandingWithNoRequestsRulePasses(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	world.publishStanding("blog", protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED)
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target})
	if err != nil {
		t.Fatalf("a standing publish with no requests rule: %v", err)
	}
	if len(result.GrantId) != 0 || !result.Expires.IsZero() || result.Audience != TlsPublishAudienceMembers {
		t.Errorf("the standing publish's result: %+v", result)
	}
	if world.approvals.filedCount() != 0 || world.api.postCount() != 0 {
		t.Errorf("a standing publish filed %d requests and posted %d statements", world.approvals.filedCount(), world.api.postCount())
	}
	if serves := backend.serves(); len(serves) != 1 || serves[0].err != nil {
		t.Fatalf("the listen behind the standing publish: %+v", serves)
	}
	testSocketAwait(t, world.service.pages, "the standing publish's page")

	// its end revokes nothing, the standing grant being the config's, and a public publish of the name, which the
	// standing grant does not give, is refused with nothing filed
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, Audience: TlsPublishAudiencePublic}); !errors.Is(err, ErrAclGrantFile) {
		t.Errorf("a publish to another audience than the standing grant gives: %v", err)
	}
	if world.approvals.filedCount() != 0 || world.api.postCount() != 0 || len(backend.serves()) != 1 {
		t.Errorf("the refused publish filed %d requests, posted %d statements, listened %d times", world.approvals.filedCount(), world.api.postCount(), len(backend.serves()))
	}
}

// A standing rule for a raw link names its client key's pin (§8.4), and the key outlives its certificate there: a
// daemon started again after the certificate's end publishes on the same key, and the guests keep their file. A new key
// in its place, which the rule does not take, refused the endpoint for good, with the old key deleted.
func TestTlsPublishStandingRawLinkKeepsItsKeyPastTheCertificate(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	settings := &TlsPublishSettings{Host: "db", Target: target, Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink}
	plan, err := newTlsPublishPlan(settings)
	if err != nil {
		t.Fatal(err)
	}
	path := tlsPublishClientCertificateFile(backend.directory, plan)
	noGrant := func(spkiSha256 []byte) bool { return false }
	taken := func(spkiSha256 []byte) error { return nil }
	pin, err := tlsPublishClientCertificate(path, "db.synthetic.example", world.clock.Now(), time.Minute, false, noGrant, taken)
	if err != nil {
		t.Fatal(err)
	}
	guestsFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	world.publishStandingRawLink("db", pin)

	world.advance(2 * time.Minute)
	result, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatalf("the publish past its certificate's end: %v", err)
	}
	if file, err := os.ReadFile(path); err != nil || result.ClientCertificateFile != path || !bytes.Equal(file, guestsFile) {
		t.Errorf("the guests' file changed: %v", err)
	}
	if len(result.GrantId) != 0 || world.approvals.filedCount() != 0 || world.api.postCount() != 0 {
		t.Errorf("the standing publish named grant %x, filed %d requests and posted %d statements", result.GrantId, world.approvals.filedCount(), world.api.postCount())
	}
	grant := tlsPublishGrantOf(world.engine.State(), AclSidecarSubject(world.hostId), "tls/443/db", "db", nil, world.clock.Now())
	if grant == nil || !bytes.Equal(grant.LinkSpkiSha256, pin) {
		t.Errorf("the front's grant is %+v", grant)
	}
	// with no grant on it the ended pair gives way to a new one
	if next, err := tlsPublishClientCertificate(path, "db.synthetic.example", world.clock.Now(), time.Minute, false, noGrant, taken); err != nil || bytes.Equal(next, pin) {
		t.Errorf("an ended pair no grant pins was kept: %v", err)
	}
}

// A standing rule takes the one key it names, so that key outlives each end of the publish: its listener's, the rule's
// own while it is out of the document, where the publish is refused with nothing asked, and an unpublish. The name is
// published again each time on the file its guests hold.
func TestTlsPublishStandingRawLinkKeepsItsKeyPastItsPublish(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	settings := &TlsPublishSettings{Host: "db", Target: target, Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink}
	plan, err := newTlsPublishPlan(settings)
	if err != nil {
		t.Fatal(err)
	}
	path := tlsPublishClientCertificateFile(backend.directory, plan)
	guestsFile, pin, err := newTlsPublishClientCertificate("db.synthetic.example", world.clock.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, guestsFile, 0o600); err != nil {
		t.Fatal(err)
	}
	withdraw := world.publishStandingRawLink("db", pin)
	published := func(when string) {
		t.Helper()
		result, err := publisher.publish(t.Context(), settings)
		if err != nil {
			t.Fatalf("the publish %s: %v", when, err)
		}
		if file, err := os.ReadFile(path); err != nil || result.ClientCertificateFile != path || !bytes.Equal(file, guestsFile) {
			t.Fatalf("the guests' file changed at the publish %s: %v", when, err)
		}
	}
	ended := func() {
		t.Helper()
		if err := publisher.publishes["tls/443/db"].endpoint.Close(); err != nil {
			t.Fatal(err)
		}
	}
	published("at first")
	ended()
	published("after its listener ended")

	withdraw()
	ended()
	for range 2 {
		if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrAclRequestNoMatch) {
			t.Fatalf("the publish with its rule withdrawn: %v", err)
		}
	}
	withdraw = world.publishStandingRawLink("db", pin)
	published("with its rule back")

	if err := publisher.unpublish(t.Context(), "db", 443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	published("after an unpublish")

	// a daemon started again past the certificate's end, while the rule is out of the document
	publisher.close()
	publisher = newTlsPublisher(backend, nil)
	world.advance(2 * time.Hour)
	withdraw()
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrAclRequestNoMatch) {
		t.Fatalf("a new daemon's publish with its rule withdrawn: %v", err)
	}
	world.publishStandingRawLink("db", pin)
	published("of a new daemon with its rule back")
	if world.approvals.filedCount() != 0 || world.api.postCount() != 0 {
		t.Errorf("the standing publishes filed %d requests and posted %d statements", world.approvals.filedCount(), world.api.postCount())
	}
}

// A daemon started again within the grant's hour publishes the name under the grant its first publish left, with nothing
// asked. The publish names that grant and its end, not the end a grant asked now would have, and its unpublish revokes
// the grant.
func TestTlsPublishAfterARestartNamesItsGrant(t *testing.T) {
	for _, settings := range []*TlsPublishSettings{
		{Host: "db"},
		{Host: "db", Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink},
	} {
		world, publisher, backend, _, target := newTlsPublishGateTest(t)
		world.publishRequests("db")
		settings.Target = target
		_, err := publisher.publish(t.Context(), settings)
		world.approve(world.pendingRequest(err))
		first, err := publisher.publish(t.Context(), settings)
		if err != nil || len(first.GrantId) == 0 {
			t.Fatalf("the approved publish: %+v, %v", first, err)
		}

		publisher.close()
		world.advance(30 * time.Minute)
		again := newTlsPublisher(backend, nil)
		second, err := again.publish(t.Context(), settings)
		if err != nil || world.approvals.filedCount() != 1 {
			t.Fatalf("the new daemon's publish: %v, %d requests filed", err, world.approvals.filedCount())
		}
		if !bytes.Equal(second.GrantId, first.GrantId) || !second.Expires.Equal(first.Expires) {
			t.Errorf("the new daemon's publish names grant %x to %s, not %x to %s", second.GrantId, second.Expires, first.GrantId, first.Expires)
		}
		if err := again.unpublish(t.Context(), "db", 443, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.install()
		if types := world.api.postedTypes(t); world.engine.State().grantRule(first.GrantId) != nil || !slices.Equal(types, []bridge.SignedType{
			bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE,
		}) {
			t.Errorf("the grant outlived the unpublish: posted %v", types)
		}
	}
}

// A standing rule that never ends gives a publish that a requests rule takes too: the publish names no end and no grant
// of its own, and its unpublish revokes nothing.
func TestTlsPublishUnderAStandingRuleNamesNoEnd(t *testing.T) {
	world, publisher, _, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	world.publishStanding("blog", protocol.AclAudience_ACL_AUDIENCE_MEMBERS)
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Expires.IsZero() || len(result.GrantId) != 0 {
		t.Errorf("the publish names grant %x to %s", result.GrantId, result.Expires)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil || world.approvals.filedCount() != 0 || world.api.postCount() != 0 {
		t.Errorf("the unpublish: %v, %d requests filed, %d statements posted", err, world.approvals.filedCount(), world.api.postCount())
	}
}

// An approved raw link's key goes on while its grant does, whatever became of the listener, and ends with the publish
// unless a standing rule has come to name it since. A publish of the name that is no raw link takes the key away with
// the grant it replaces.
func TestTlsPublishApprovedRawLinkKeyEndsWithItsLastGrant(t *testing.T) {
	for _, c := range []struct {
		name string
		// a document rule names the key once the publish is approved
		standing bool
		// the name is published over http in the raw link's place, not unpublished
		replaced bool
	}{
		{name: "unpublished"},
		{name: "unpublished under a standing rule", standing: true},
		{name: "replaced", replaced: true},
	} {
		world, publisher, _, _, target := newTlsPublishGateTest(t)
		world.publishRequests("db")
		approved := func(settings *TlsPublishSettings) *TlsPublishResult {
			settings.Target = target
			_, err := publisher.publish(t.Context(), settings)
			world.approve(world.pendingRequest(err))
			result, err := publisher.publish(t.Context(), settings)
			if err != nil || len(result.GrantId) == 0 {
				t.Fatalf("%s: the approved publish: %+v, %v", c.name, result, err)
			}
			return result
		}
		settings := &TlsPublishSettings{Host: "db", Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink}
		first := approved(settings)
		guestsFile, err := os.ReadFile(first.ClientCertificateFile)
		if err != nil {
			t.Fatal(err)
		}
		pin, _ := tlsPublishClientCertificatePin(guestsFile)
		// the listener ends before the grant: published again with nothing asked, on the same key
		if err := publisher.publishes[first.Name].endpoint.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := publisher.publish(t.Context(), settings); err != nil || world.approvals.filedCount() != 1 {
			t.Fatalf("%s: published again: %v, %d requests filed", c.name, err, world.approvals.filedCount())
		}
		if file, err := os.ReadFile(first.ClientCertificateFile); err != nil || !bytes.Equal(file, guestsFile) {
			t.Errorf("%s: the guests' file changed under its own grant: %v", c.name, err)
		}
		if c.standing {
			world.publishStandingRawLink("db", pin)
		}

		if c.replaced {
			if err := publisher.publishes[first.Name].endpoint.Close(); err != nil {
				t.Fatal(err)
			}
			approved(&TlsPublishSettings{Host: "db"})
		} else if err := publisher.unpublish(t.Context(), "db", 443, SidecarActConfirmed); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := os.Stat(first.ClientCertificateFile); (err == nil) != c.standing {
			t.Errorf("%s: the client-certificate file stands %t", c.name, err == nil)
		}
	}
}

// A daemon that stops leaves its publish's grant in force. A publish of the same name with other fields, once a member
// approves it, revokes that grant, where the two together closed the name to everyone for as long as the first ran: a
// raw link's whose client-certificate file was damaged, its key lost, and another audience's. A grant for another name
// stands.
func TestTlsPublishEndsAnEarlierPublishsGrantWithOtherFields(t *testing.T) {
	for _, c := range []struct {
		name  string
		first *TlsPublishSettings
		next  *TlsPublishSettings
		// the first publish's file is left empty, as a crash leaves it
		damaged  bool
		audience protocol.AclAudience
	}{
		{
			name:     "a lost link key",
			first:    &TlsPublishSettings{Host: "db", Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink},
			next:     &TlsPublishSettings{Host: "db", Tcp: true, Alpn: []string{"postgresql"}, Audience: TlsPublishAudienceLink},
			damaged:  true,
			audience: protocol.AclAudience_ACL_AUDIENCE_LINK,
		},
		{
			name:     "another audience",
			first:    &TlsPublishSettings{Host: "db"},
			next:     &TlsPublishSettings{Host: "db", Audience: TlsPublishAudienceMembersDevice},
			audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		},
	} {
		world, publisher, backend, _, target := newTlsPublishGateTest(t)
		world.publishRequests("db")
		world.publishRequests("blog")
		approved := func(publisher *tlsPublisher, settings *TlsPublishSettings) *TlsPublishResult {
			settings.Target = target
			_, err := publisher.publish(t.Context(), settings)
			world.approve(world.pendingRequest(err))
			result, err := publisher.publish(t.Context(), settings)
			if err != nil || len(result.GrantId) == 0 {
				t.Fatalf("%s: the approved publish: %+v, %v", c.name, result, err)
			}
			return result
		}
		other := approved(publisher, &TlsPublishSettings{Host: "blog"})
		first := approved(publisher, c.first)
		// the daemon stops, and its publishes with it
		publisher.close()
		if c.damaged {
			if err := os.WriteFile(first.ClientCertificateFile, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		next := approved(newTlsPublisher(backend, nil), c.next)
		if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{
			bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_ACTIVATE,
			bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE,
		}) {
			t.Errorf("%s: the publishes posted %v", c.name, types)
		}
		// the engine follows the log, and the front holds the new publish's grant alone
		world.install()
		state := world.engine.State()
		if state.grantRule(first.GrantId) != nil || state.grantRule(other.GrantId) == nil {
			t.Errorf("%s: the first grant stands %t, the other name's %t", c.name, state.grantRule(first.GrantId) != nil, state.grantRule(other.GrantId) != nil)
		}
		grant := tlsPublishGrantOf(state, AclSidecarSubject(world.hostId), "tls/443/db", "db", nil, world.clock.Now())
		if grant == nil || grant.Audience != c.audience || len(grant.GrantIds) != 1 || !bytes.Equal(grant.GrantIds[0], next.GrantId) {
			t.Fatalf("%s: the front's grant is %+v", c.name, grant)
		}
		if c.damaged {
			encoded, err := os.ReadFile(next.ClientCertificateFile)
			if err != nil {
				t.Fatal(err)
			}
			if pin, _ := tlsPublishClientCertificatePin(encoded); !bytes.Equal(grant.LinkSpkiSha256, pin) {
				t.Errorf("%s: the grant pins another key than the file holds", c.name)
			}
		}
	}
}

// A sign-in publish at the real gate (owner decisions 811, 812; QD-1506, QD-1510): an invited endpoint where visitors
// pay, which a member's own approval decides as it decides members, files a version-6 action through the production
// grant filer; the member's decision spends it into one GrantActivate whose fold the engine reads back as the name's
// grant, invited and visitors paying, and the listen behind it runs on that grant.
func TestTlsPublishSignInAtTheRealGate(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target, Audience: TlsPublishAudienceInvited, VisitorPays: TlsPublishVisitorPaysRequired}
	_, err := publisher.publish(t.Context(), settings)
	request := world.pendingRequest(err)
	action := request.Action.Action
	if action.GetVersion() != canonicalActionVersionTlsSignIn || action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_INVITED) ||
		action.GetVisitorPays() != uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED) || action.GetOpenRoutes() {
		t.Fatalf("the request's action: %+v", action)
	}
	settings.Decision = world.decision(request)
	result, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatalf("the approved publish: %v (the log's last verdict %+v)", err, world.net.verdicts[world.net.n])
	}
	if result.Audience != TlsPublishAudienceInvited || result.VisitorPays != TlsPublishVisitorPaysRequired || result.OpenRoutes {
		t.Errorf("the result %+v", result)
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE}) {
		t.Errorf("the publish posted %v", types)
	}
	if serves := backend.serves(); len(serves) != 1 || serves[0].err != nil || !serves[0].engineHad {
		t.Fatalf("the listen behind the publish: %+v", serves)
	}
	// the engine reads the folded grant back as the name's: invited, visitors paying, every route required
	state := world.engine.State()
	if state == nil {
		t.Fatal("the engine holds no state")
	}
	names := state.PublishedNames(world.clock.Now())
	index := slices.IndexFunc(names, func(name *AclPublishedName) bool { return name.Host == "blog" && name.Port == 443 })
	if index < 0 || !names[index].Agreed || names[index].Audience != protocol.AclAudience_ACL_AUDIENCE_INVITED ||
		names[index].VisitorPays != protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED || names[index].OpenRoutes {
		t.Errorf("the engine's published names %+v", names)
	}
}
