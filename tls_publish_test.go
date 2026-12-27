//go:build !sidecar_http && !ios_extension && !js

// §13.10's publish on a fake of what it runs on: the gate, the grant filer, the certificate, the listener and its
// front. The target is a loopback listener on a port the kernel picks.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A served endpoint, which records its close.
type tlsPublishTestEndpoint struct {
	target   *TlsFrontTarget
	settings *SocketListenSettings
	closed   bool
	// the visitors' sessions served with an older group
	olderCount uint64
}

func (self *tlsPublishTestEndpoint) Close() error {
	self.closed = true
	return nil
}

// Whether it was closed.
func (self *tlsPublishTestEndpoint) isClosed() bool {
	return self.closed
}

// As many sessions of older protocols as the test says.
func (self *tlsPublishTestEndpoint) OlderTlsSessionCount() uint64 {
	return self.olderCount
}

// What a publish runs on, scripted: a gate that waits for the test's approval, and records of each call.
type tlsPublishTestBackend struct {
	t         *testing.T
	networkId Id
	sidecarId Id
	current   time.Time
	directory string

	stateLock sync.Mutex
	// the gate: pending until approved, then spent under grantId, or under a standing grant with none
	approved         bool
	standing         bool
	approvalId       Id
	grantId          []byte
	clients          []string
	clientsErr       error
	ports            []int
	grantCount       int
	authorized       []*SidecarAction
	certificates     int
	refusals         []TlsProbeRefusal
	endpoints        []*tlsPublishTestEndpoint
	revoked          [][]byte
	revokeOrigins    []SidecarActOrigin
	revokeErr        error
	lastStoredAction *StoredCanonicalAction
	// no requests rule takes the publish, and whether a standing grant covers it then
	noRule          bool
	standingCover   bool
	refileExpiresMs int64
	// what the network's plan holds a name for, 0 for no bound
	plan time.Duration
	// what serving answers in place of an endpoint
	serveErr error
	// what a test makes of each endpoint, nil for itself
	wrap      func(endpoint tlsPublishEndpoint) tlsPublishEndpoint
	withdrawn []Id
	// what priorGrant answers
	priorGrantId []byte
	priorStands  bool
	// where set, the outcome an approved gate gives in place of done
	outcomeState ApprovalOutcomeState
	outcomeErr   error
	// what the log's reading comes to, and whether a revoked grant stays in the engine all the same
	catchUpErr error
	lingers    bool
	// what supersededGrants answers
	superseded [][]byte
	// where set, what the approved gate's effect comes to
	effectErr error
	// where set, what the certificate's order comes to
	onCertificate func() error
}

func newTlsPublishTestBackend(t *testing.T) *tlsPublishTestBackend {
	t.Helper()
	grantId := sha256.Sum256([]byte("a publish grant"))
	return &tlsPublishTestBackend{
		t:          t,
		networkId:  testNetworkId,
		sidecarId:  tlsCertTestId("a publishing sidecar"),
		current:    time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC),
		directory:  t.TempDir(),
		approvalId: tlsCertTestId("a publish approval"),
		grantId:    grantId[:],
		clients:    []string{"laptop", "phone"},
	}
}

func (self *tlsPublishTestBackend) identity() (Id, Id, error) {
	return self.networkId, self.sidecarId, nil
}

func (self *tlsPublishTestBackend) names(ctx context.Context) (*TlsCertNames, error) {
	return &TlsCertNames{Root: tlsCertTestRoot, Label: tlsCertTestLabel}, nil
}

func (self *tlsPublishTestBackend) clientNames() ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.clients), self.clientsErr
}

// As AclGrantFiler.Action fills a publish's grant from the rule that takes it: the rule's id and its default expiry.
func (self *tlsPublishTestBackend) grantAction(ctx context.Context, base *protocol.CanonicalAction, request *AclGrantRequest, now time.Time) (*StoredCanonicalAction, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grantCount += 1
	if self.noRule {
		return nil, fmt.Errorf("%w: %w", ErrAclGrantFile, ErrAclRequestNoMatch)
	}
	action := proto.Clone(base).(*protocol.CanonicalAction)
	action.Subject = request.Subject.Bytes()
	action.GrantDst = slices.Clone(request.GrantDst)
	action.GrantAllow = slices.Clone(request.GrantAllow)
	action.ExpiresMillis = request.ExpiresMs
	if action.ExpiresMillis == 0 {
		action.ExpiresMillis = now.Add(24 * time.Hour).UnixMilli()
	}
	ruleId := tlsCertTestId("a requests rule")
	action.RuleId = ruleId[:]
	stored, err := NewCanonicalAction(action)
	if err != nil {
		return nil, err
	}
	self.lastStoredAction = stored
	return stored, nil
}

type tlsPublishTestEffect struct{}

func (self *tlsPublishTestEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	return nil, nil
}

func (self *tlsPublishTestBackend) grantEffect(action *StoredCanonicalAction) SidecarEffect {
	return &tlsPublishTestEffect{}
}

func (self *tlsPublishTestBackend) standingGrant(action *StoredCanonicalAction, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastStoredAction = action
	return self.standingCover
}

func (self *tlsPublishTestBackend) priorGrant(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id, now time.Time) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.priorGrantId), self.priorStands
}

// The next request is another one, with no answer yet.
func (self *tlsPublishTestBackend) withdraw(ctx context.Context, approvalId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withdrawn = append(self.withdrawn, approvalId)
	self.approved, self.approvalId = false, NewId()
	return nil
}

func (self *tlsPublishTestBackend) authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.authorized = append(self.authorized, action)
	if self.standing {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone}
		return nil
	}
	if !self.approved {
		return &ApprovalPendingError{ApprovalId: self.approvalId}
	}
	if self.effectErr != nil {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: self.effectErr}
		return nil
	}
	if self.outcomeState != "" {
		action.Outcome = &SidecarOutcome{State: self.outcomeState, Err: self.outcomeErr}
		return nil
	}
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: slices.Clone(self.grantId)}
	return nil
}

func (self *tlsPublishTestBackend) ensureCertificate(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.certificates += 1
	if self.onCertificate != nil {
		return self.onCertificate()
	}
	return nil
}

func (self *tlsPublishTestBackend) daemonPorts() []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.ports)
}

func (self *tlsPublishTestBackend) planLongest(ctx context.Context) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.plan
}

func (self *tlsPublishTestBackend) recordProbeRefusal(refusal TlsProbeRefusal) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusals = append(self.refusals, refusal)
}

func (self *tlsPublishTestBackend) serve(ctx context.Context, target *TlsFrontTarget, settings *SocketListenSettings) (tlsPublishEndpoint, error) {
	if _, err := newTlsFrontTarget(target); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.serveErr != nil {
		return nil, self.serveErr
	}
	endpoint := &tlsPublishTestEndpoint{target: target, settings: settings}
	self.endpoints = append(self.endpoints, endpoint)
	if self.wrap != nil {
		return self.wrap(endpoint), nil
	}
	return endpoint, nil
}

func (self *tlsPublishTestBackend) revokeGrant(ctx context.Context, grantId []byte, origin SidecarActOrigin) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.revokeErr != nil {
		return self.revokeErr
	}
	self.revoked = append(self.revoked, grantId)
	self.revokeOrigins = append(self.revokeOrigins, origin)
	return nil
}

// No engine here holds an earlier publish's grant, but for those a test gives, until each is revoked.
func (self *tlsPublishTestBackend) supersededGrants(action *protocol.CanonicalAction, now time.Time) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.superseded), func(grantId []byte) bool {
		return slices.ContainsFunc(self.revoked, func(revoked []byte) bool { return bytes.Equal(revoked, grantId) })
	})
}

// No engine here holds a publish's grant.
func (self *tlsPublishTestBackend) publishGrant(action *protocol.CanonicalAction, now time.Time) ([]byte, int64, bool) {
	return nil, 0, false
}

// No engine here holds a grant that names a raw link's key.
func (self *tlsPublishTestBackend) linkKeyGrants(name string, spkiSha256 []byte, now time.Time) [][]byte {
	return nil
}

// No engine here holds a re-file's predecessor, unless a test gives its end.
func (self *tlsPublishTestBackend) refilePredecessor(name string, grantId []byte, now time.Time) (int64, protocol.AclVisitorPays, error) {
	if self.refileExpiresMs != 0 {
		return self.refileExpiresMs, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF, nil
	}
	return 0, 0, ErrTlsRefileRefused
}

func (self *tlsPublishTestBackend) catchUp(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.catchUpErr
}

// Every grant stands until it is revoked.
func (self *tlsPublishTestBackend) grantStands(grantId []byte, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lingers || !slices.ContainsFunc(self.revoked, func(revoked []byte) bool { return bytes.Equal(revoked, grantId) })
}

func (self *tlsPublishTestBackend) refileCurrent(successor []byte, predecessor []byte, now time.Time) bool {
	return false
}

func (self *tlsPublishTestBackend) clientCertificateDirectory() (string, error) {
	return self.directory, nil
}

func (self *tlsPublishTestBackend) now() time.Time {
	return self.current
}

func (self *tlsPublishTestBackend) approve() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.approved = true
}

// A publisher on a scripted backend, and a local service to publish.
func newTlsPublishTest(t *testing.T) (*tlsPublisher, *tlsPublishTestBackend, string) {
	t.Helper()
	backend := newTlsPublishTestBackend(t)
	target := newTlsProbeTestTarget(t, "<html><head><title>A blog</title></head></html>")
	return newTlsPublisher(backend, nil), backend, target
}

func TestTlsPublishThroughApproval(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	settings := &TlsPublishSettings{Host: "blog", Target: target}

	// with no active approved grant the request is filed, and the caller is told its id to approve
	_, err := publisher.publish(t.Context(), settings)
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) || pending.ApprovalId != backend.approvalId {
		t.Fatalf("a publish with no grant: %v", err)
	}
	if len(backend.endpoints) != 0 || backend.certificates != 0 || len(publisher.list()) != 0 {
		t.Fatalf("something ran before the approval")
	}
	// the action is the daemon's own: the host, the port, the default audience, the mode and the grant asked for
	action := backend.lastStoredAction.Action
	if action.GetKind() != uint32(SidecarActionPublish) || action.GetHost() != "blog" || action.GetPort() != 443 {
		t.Errorf("the action %+v", action)
	}
	if action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS) || action.GetAppMode() != uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP) {
		t.Errorf("audience %d, app mode %d", action.GetAudience(), action.GetAppMode())
	}
	if !slices.Equal(action.GetGrantDst(), []string{"dns:blog", "sock:tls/443/blog"}) || !slices.Equal(action.GetGrantAllow(), []string{"publish", "listen"}) {
		t.Errorf("the grant asked for: %v %v", action.GetGrantDst(), action.GetGrantAllow())
	}
	if !bytes.Equal(action.GetSubject(), backend.sidecarId[:]) || len(action.GetLinkSpkiSha256()) != 0 {
		t.Errorf("subject or pin")
	}
	filed := backend.authorized[0]
	targetPort := netip.MustParseAddrPort(target).Port()
	if filed.Kind != SidecarActionPublish || filed.Detail == nil || filed.Detail.LocalPort != uint32(targetPort) || !slices.Equal(filed.Detail.Alpn, []string{"h2", "http/1.1"}) {
		t.Errorf("the request's detail %+v", filed.Detail)
	}
	if filed.Effect == nil || !bytes.Equal(filed.Canonical, backend.lastStoredAction.Bytes) {
		t.Errorf("the filed action is not the stored one with its effect")
	}

	// the same call after the decision carries on: certificate, probe, listener, front
	backend.approve()
	result, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	serverName := "blog." + tlsCertTestLabel + "." + tlsCertTestRoot
	if result.Name != "tls/443/blog" || result.Url != "https://"+serverName || !slices.Equal(result.ServerNames, []string{serverName}) {
		t.Errorf("result %+v", result)
	}
	if result.Audience != TlsPublishAudienceMembers || result.AppMode != TlsPublishAppModeHttp || result.Passthrough != "passthrough: key on this device" {
		t.Errorf("result %+v", result)
	}
	if !bytes.Equal(result.GrantId, backend.grantId) || !result.Expires.Equal(backend.current.Add(24*time.Hour)) || !result.Serving || result.ClientCertificateFile != "" {
		t.Errorf("result %+v", result)
	}
	if backend.certificates != 1 || len(backend.endpoints) != 1 {
		t.Fatalf("%d certificates, %d endpoints", backend.certificates, len(backend.endpoints))
	}
	endpoint := backend.endpoints[0]
	if endpoint.target.Name != "tls/443/blog" || endpoint.target.LocalAddress != target || endpoint.target.AppMode != "http" || endpoint.target.ProxyProtocol || endpoint.target.Forwarded {
		t.Errorf("the front's target %+v", endpoint.target)
	}
	if endpoint.settings.AppMode != "http" || !slices.Equal(endpoint.settings.Alpn, []string{"h2", "http/1.1"}) {
		t.Errorf("the listen's settings %+v", endpoint.settings)
	}
	if list := publisher.list(); len(list) != 1 || list[0].Name != result.Name {
		t.Errorf("the publishes %+v", list)
	}
	// a second publish of the name is refused, and files nothing
	grantCount := backend.grantCount
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishPublished) || backend.grantCount != grantCount {
		t.Errorf("a second publish: %v", err)
	}
}

func TestTlsPublishEachFlag(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	port := strconv.Itoa(int(netip.MustParseAddrPort(target).Port()))
	httpAlpn := []string{tlsAlpnH2, tlsAlpnHttp11}
	// a bare port takes 127.0.0.1
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{
		Host:          "@",
		Port:          8443,
		Target:        port,
		Audience:      TlsPublishAudiencePublic,
		Alpn:          httpAlpn,
		ProxyProtocol: true,
		Expires:       2 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	apex := tlsCertTestLabel + "." + tlsCertTestRoot
	if result.Name != "tls/8443/@" || result.Url != "https://"+apex+":8443" || result.Audience != TlsPublishAudiencePublic {
		t.Errorf("result %+v", result)
	}
	if !result.Expires.Equal(backend.current.Add(2 * time.Hour)) {
		t.Errorf("expires %s", result.Expires)
	}
	action := backend.lastStoredAction.Action
	if action.GetPort() != 8443 || action.GetHost() != "@" || action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC) {
		t.Errorf("the action %+v", action)
	}
	if !slices.Equal(action.GetGrantDst(), []string{"dns:@", "sock:tls/8443/@"}) || action.GetExpiresMillis() != backend.current.Add(2*time.Hour).UnixMilli() {
		t.Errorf("the grant asked for: %v until %d", action.GetGrantDst(), action.GetExpiresMillis())
	}
	endpoint := backend.endpoints[0]
	// --proxy-protocol on http is a Forwarded header, never a PROXY header the service would read as a request
	if endpoint.target.LocalAddress != "127.0.0.1:"+port || !endpoint.target.Forwarded || endpoint.target.ProxyProtocol {
		t.Errorf("the front's target %+v", endpoint.target)
	}
	if len(endpoint.target.Alpn) != 0 || !slices.Equal(endpoint.settings.Alpn, httpAlpn) || !slices.Equal(backend.authorized[0].Detail.Alpn, httpAlpn) {
		t.Errorf("HTTP ALPN in front %v, registration %v, approval %v", endpoint.target.Alpn, endpoint.settings.Alpn, backend.authorized[0].Detail.Alpn)
	}
	for _, audience := range []string{TlsPublishAudienceMembersDevice, TlsPublishAudienceLink} {
		other, otherBackend, otherTarget := newTlsPublishTest(t)
		otherBackend.approve()
		result, err := other.publish(t.Context(), &TlsPublishSettings{Host: "docs", Target: otherTarget, Audience: audience})
		// an http link is a signed URL token, never a client certificate
		if err != nil || result.Audience != audience || result.ClientCertificateFile != "" || len(otherBackend.lastStoredAction.Action.GetLinkSpkiSha256()) != 0 {
			t.Errorf("audience %s: %+v, %v", audience, result, err)
		}
	}
}

// An http link publish answers its guest link to its own caller alone: no list holds it, no other audience has one, and
// a publish whose link can't be made opens to nobody until the person asks for one.
func TestTlsPublishAnswersAGuestLinkOnce(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	var linkErr error
	links := []*tlsPublishLinkTestEndpoint{}
	backend.wrap = func(endpoint tlsPublishEndpoint) tlsPublishEndpoint {
		link := &tlsPublishLinkTestEndpoint{tlsPublishEndpoint: endpoint, err: linkErr}
		links = append(links, link)
		return link
	}
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "docs", Target: target, Audience: TlsPublishAudienceLink})
	if err != nil || publisher.linkOf("tls/443/docs") != result.Url+"/secret-1" {
		t.Fatalf("the link publish answered %+v, %v", result, err)
	}
	said, err := json.Marshal([]any{result, newDaemonTlsPublishStatus(result), publisher.list()})
	if err != nil || strings.Contains(string(said), "secret") || len(publisher.list()) != 1 {
		t.Errorf("the list holds a guest link: %s, %v", said, err)
	}
	open, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, Audience: TlsPublishAudiencePublic})
	if err != nil || publisher.linkOf("tls/443/blog") != "" || links[1].made != 0 {
		t.Errorf("a public publish answered %+v, %v", open, err)
	}

	linkErr = ErrTlsPublishUnavailable
	if result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "wiki", Target: target, Audience: TlsPublishAudienceLink}); err != nil || publisher.linkOf("tls/443/wiki") != "" {
		t.Errorf("a link publish with no link: %+v, %v", result, err)
	}
	if _, err := publisher.newLink("tls/443/wiki"); !errors.Is(err, ErrTlsPublishUnavailable) || publisher.linkOf("tls/443/wiki") != "" {
		t.Errorf("a link that can't be made: %v", err)
	}
	links[2].err = nil
	if link, err := publisher.newLink("tls/443/wiki"); err != nil || link == "" || publisher.linkOf("tls/443/wiki") != link {
		t.Errorf("the link asked for again: %q, %v", link, err)
	}
}

func TestTlsPublishRefusesBeforeAnyFiling(t *testing.T) {
	cases := []struct {
		name     string
		settings *TlsPublishSettings
		want     error
	}{
		{name: "a port outside the four", settings: &TlsPublishSettings{Host: "blog", Port: 80}, want: ErrTlsPublishInvalid},
		{name: "another port outside the four", settings: &TlsPublishSettings{Host: "blog", Port: 8080}, want: ErrTlsPublishInvalid},
		{name: "a host off the grammar", settings: &TlsPublishSettings{Host: "bad_host"}, want: ErrTlsPublishInvalid},
		{name: "no host", settings: &TlsPublishSettings{Host: ""}, want: ErrTlsPublishInvalid},
		{name: "a host with a path", settings: &TlsPublishSettings{Host: "blog/x"}, want: ErrTlsPublishInvalid},
		{name: "a scoped host", settings: &TlsPublishSettings{Host: "blog.eng"}, want: ErrTlsPublishInvalid},
		{name: "the system host", settings: &TlsPublishSettings{Host: "mta-sts"}, want: ErrTlsPublishHostTaken},
		{name: "the system host on another port", settings: &TlsPublishSettings{Host: "mta-sts", Port: 8443}, want: ErrTlsPublishHostTaken},
		{name: "a client's name", settings: &TlsPublishSettings{Host: "laptop"}, want: ErrTlsPublishHostTaken},
		{name: "an audience that is none", settings: &TlsPublishSettings{Host: "blog", Audience: "everyone"}, want: ErrTlsPublishInvalid},
		{name: "raw to members", settings: &TlsPublishSettings{Host: "blog", Tcp: true}, want: ErrTlsPublishInvalid},
		{name: "raw to members-device", settings: &TlsPublishSettings{Host: "blog", Tcp: true, Audience: TlsPublishAudienceMembersDevice}, want: ErrTlsPublishInvalid},
		{name: "an empty ALPN id", settings: &TlsPublishSettings{Host: "blog", Alpn: []string{""}}, want: ErrTlsPublishInvalid},
		{name: "an HTTP ALPN subset", settings: &TlsPublishSettings{Host: "blog", Alpn: []string{tlsAlpnHttp11}}, want: ErrTlsPublishInvalid},
		{name: "a raw ALPN on HTTP", settings: &TlsPublishSettings{Host: "blog", Alpn: []string{"mqtt"}}, want: ErrTlsPublishInvalid},
		{name: "an expiry in the past", settings: &TlsPublishSettings{Host: "blog", Expires: -time.Hour}, want: ErrTlsPublishInvalid},
	}
	for _, c := range cases {
		publisher, backend, target := newTlsPublishTest(t)
		backend.approve()
		c.settings.Target = target
		if _, err := publisher.publish(t.Context(), c.settings); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if backend.grantCount != 0 || len(backend.authorized) != 0 || len(backend.endpoints) != 0 {
			t.Errorf("%s: something was filed or served", c.name)
		}
	}
	for _, target := range []string{"", "notaport", "localhost:8080", "127.0.0.1:0", "70000"} {
		publisher, backend, _ := newTlsPublishTest(t)
		if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); !errors.Is(err, ErrTlsPublishInvalid) || backend.grantCount != 0 {
			t.Errorf("target %q: %v", target, err)
		}
	}
	if _, err := newTlsPublisher(newTlsPublishTestBackend(t), nil).publish(t.Context(), nil); !errors.Is(err, ErrTlsPublishInvalid) {
		t.Errorf("no settings: %v", err)
	}
	// with no verified config to read the client names from, the check has not passed
	publisher, backend, target := newTlsPublishTest(t)
	backend.clientsErr = errors.New("no verified state")
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); !errors.Is(err, ErrTlsPublishUnavailable) || backend.grantCount != 0 {
		t.Errorf("no client names: %v", err)
	}
}

func TestTlsPublishRefusesAndRecordsTheDaemonsPortAndAnAgentUi(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	backend.ports = []int{int(netip.MustParseAddrPort(target).Port())}
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); !errors.Is(err, ErrTlsProbeRefused) {
		t.Fatalf("the daemon's port: %v", err)
	}
	agentUi := newTlsProbeTestTarget(t, tlsProbeTestAgentUis["mcp-inspector"])
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: agentUi}); !errors.Is(err, ErrTlsProbeRefused) {
		t.Fatalf("an agent UI: %v", err)
	}
	if !slices.Equal(backend.refusals, []TlsProbeRefusal{TlsProbeRefusalDaemonPort, TlsProbeRefusalAgentUi}) {
		t.Errorf("recorded %v", backend.refusals)
	}
	if len(backend.endpoints) != 0 || len(publisher.list()) != 0 {
		t.Errorf("a refused target was served")
	}
	// the name is free for a target that passes
	backend.ports = nil
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); err != nil {
		t.Errorf("a publish after a refused target: %v", err)
	}
}

func TestTlsPublishTcpShapes(t *testing.T) {
	// --tcp --audience public: raw, with no client certificate and no ALPN of its own
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "mqtt", Port: 8883, Target: target, Tcp: true, Audience: TlsPublishAudiencePublic, ProxyProtocol: true})
	if err != nil {
		t.Fatal(err)
	}
	serverName := "mqtt." + tlsCertTestLabel + "." + tlsCertTestRoot
	if result.AppMode != TlsPublishAppModeRaw || result.Url != serverName+":8883" || result.ClientCertificateFile != "" {
		t.Errorf("result %+v", result)
	}
	action := backend.lastStoredAction.Action
	if action.GetAppMode() != uint32(protocol.AclAppMode_ACL_APP_MODE_RAW) || len(action.GetLinkSpkiSha256()) != 0 {
		t.Errorf("the action %+v", action)
	}
	endpoint := backend.endpoints[0]
	if endpoint.target.AppMode != "raw" || len(endpoint.target.Alpn) != 0 || !endpoint.target.ProxyProtocol || endpoint.target.Forwarded || endpoint.settings.AppMode != "raw" {
		t.Errorf("the front's target %+v", endpoint.target)
	}

	// --tcp --audience link: a client key and certificate in a file of mode 0600, whose pin the request carries
	link, linkBackend, linkTarget := newTlsPublishTest(t)
	rawAlpn := []string{"postgresql"}
	settings := &TlsPublishSettings{Host: "db", Port: 5671, Target: linkTarget, Tcp: true, Audience: TlsPublishAudienceLink, Alpn: rawAlpn}
	_, err = link.publish(t.Context(), settings)
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("a raw link with no grant: %v", err)
	}
	pin := slices.Clone(linkBackend.lastStoredAction.Action.GetLinkSpkiSha256())
	if len(pin) != sha256.Size {
		t.Fatalf("a raw link's request carries no pin")
	}
	// the call after the approval pins the same key
	linkBackend.approve()
	result, err = link.publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(linkBackend.lastStoredAction.Action.GetLinkSpkiSha256(), pin) {
		t.Errorf("the pin changed between the request and its use")
	}
	linkEndpoint := linkBackend.endpoints[0]
	if !slices.Equal(linkEndpoint.target.Alpn, rawAlpn) || !slices.Equal(linkEndpoint.settings.Alpn, rawAlpn) || !slices.Equal(linkBackend.authorized[0].Detail.Alpn, rawAlpn) {
		t.Errorf("raw ALPN in front %v, registration %v, approval %v", linkEndpoint.target.Alpn, linkEndpoint.settings.Alpn, linkBackend.authorized[0].Detail.Alpn)
	}
	if result.ClientCertificateFile == "" {
		t.Fatalf("a raw link's result names no client-certificate file")
	}
	info, err := os.Stat(result.ClientCertificateFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the client-certificate file: %v, %v", info, err)
	}
	encoded, err := os.ReadFile(result.ClientCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	certificateBlock, rest := pem.Decode(encoded)
	keyBlock, _ := pem.Decode(rest)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" || keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatalf("the file is not a certificate and its key")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if spkiSha256 := sha256.Sum256(certificate.RawSubjectPublicKeyInfo); !bytes.Equal(spkiSha256[:], pin) {
		t.Errorf("the pin is not the file's key")
	}
	if !slices.Contains(certificate.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Errorf("the certificate is no client's")
	}
	// the result names the file and holds none of it (I-7)
	if bytes.Contains([]byte(result.Url+result.Name+result.ClientCertificateFile), keyBlock.Bytes) {
		t.Errorf("the result carries the key")
	}
	// the file ends with the publish
	if err := link.unpublish(t.Context(), "db", 5671, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(result.ClientCertificateFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the client-certificate file outlived its publish: %v", err)
	}
}

// The list says how many visitors a publish served without the post-quantum key exchange, for the person who published,
// and tls.status passes it on: a count, left out while there is none (§13.7).
func TestTlsPublishListCountsOlderTlsSessions(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "db", Port: 5671, Target: target, Tcp: true, Audience: TlsPublishAudienceLink}
	if _, err := publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	for _, count := range []uint64{0, 3} {
		backend.endpoints[0].olderCount = count
		listed := publisher.list()
		if len(listed) != 1 || listed[0].OlderTlsSessionCount != count {
			t.Fatalf("the list after %d older sessions: %+v", count, listed)
		}
		encoded, err := json.Marshal(newDaemonTlsPublishStatus(listed[0]))
		if err != nil || strings.Contains(string(encoded), "older_tls_session_count") != (count != 0) {
			t.Fatalf("the status after %d older sessions: %s, %v", count, encoded, err)
		}
	}
	// the publisher's own row never holds a count that a later list would show as current
	if row := publisher.publishes["tls/5671/db"]; row == nil || row.result.OlderTlsSessionCount != 0 {
		t.Fatalf("the kept row: %+v", row)
	}
}

// A publish whose listener ended with its grant is no live one: it is listed no more, has nothing to change, and gives
// its name to the next publish, whose guests get a client certificate of their own.
func TestTlsPublishAgainOnceItsListenerEnded(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "db", Port: 5671, Target: target, Tcp: true, Audience: TlsPublishAudienceLink}
	first, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	firstCertificate, err := os.ReadFile(first.ClientCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishPublished) {
		t.Fatalf("a second publish of a live name: %v", err)
	}
	backend.endpoints[0].closed = true
	if len(publisher.list()) != 0 || len(publisher.listings()) != 0 {
		t.Errorf("an ended publish is listed: %+v", publisher.list())
	}
	second, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatalf("publish again: %v", err)
	}
	if len(backend.endpoints) != 2 || backend.endpoints[1].closed || len(publisher.list()) != 1 {
		t.Errorf("published again on %d listeners, listed %+v", len(backend.endpoints), publisher.list())
	}
	if certificate, err := os.ReadFile(second.ClientCertificateFile); err != nil || bytes.Equal(certificate, firstCertificate) {
		t.Errorf("the new publish's guests hold the ended one's client certificate: %v", err)
	}
}

// A daemon that stops with a raw link published leaves its client-certificate file. The publish made after it pins the
// same key while that certificate runs, so the guests keep the file they were given, and a new key once it has ended.
func TestTlsPublishRawLinkFileLastsAsLongAsItsCertificate(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "db", Port: 5671, Target: target, Tcp: true, Audience: TlsPublishAudienceLink}
	first, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	pin := slices.Clone(backend.lastStoredAction.Action.GetLinkSpkiSha256())
	firstFile, err := os.ReadFile(first.ClientCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	start := backend.current
	lifetime := DefaultSidecarTlsSettings().PublishLinkCertificateLifetime

	// a second before its end the restarted daemon pins the same key
	backend.current = start.Add(lifetime - time.Second)
	if _, err := newTlsPublisher(backend, nil).publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backend.lastStoredAction.Action.GetLinkSpkiSha256(), pin) {
		t.Errorf("a restarted daemon changed the key of a certificate that still runs")
	}

	// at its end the next publish has a key and a file of its own
	backend.current = start.Add(lifetime)
	last, err := newTlsPublisher(backend, nil).publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	lastPin := backend.lastStoredAction.Action.GetLinkSpkiSha256()
	if len(lastPin) != sha256.Size || bytes.Equal(lastPin, pin) {
		t.Errorf("a publish pins the key whose certificate has ended")
	}
	lastFile, err := os.ReadFile(last.ClientCertificateFile)
	if err != nil || bytes.Equal(lastFile, firstFile) {
		t.Fatalf("the ended certificate's file was kept: %v", err)
	}
	if got, end := tlsPublishClientCertificatePin(lastFile); !bytes.Equal(got, lastPin) || !backend.current.Before(end) {
		t.Errorf("the file does not hold the pinned key under a certificate that runs to %s", end)
	}
	if info, err := os.Stat(last.ClientCertificateFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the new client-certificate file: %v, %v", info, err)
	}
}

// A client-certificate file that a crash cut short never refuses its endpoint's next publish: it holds no key a guest
// could use, so a new pair takes its place.
func TestTlsPublishRawLinkReplacesADamagedFile(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "db", Port: 5671, Target: target, Tcp: true, Audience: TlsPublishAudienceLink}
	first, err := publisher.publish(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(first.ClientCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	pin := slices.Clone(backend.lastStoredAction.Action.GetLinkSpkiSha256())
	certificateBlock, _ := pem.Decode(whole)
	// nothing written, the certificate cut, its key missing, and its key cut
	certificateByteCount := len(pem.EncodeToMemory(certificateBlock))
	for _, byteCount := range []int{0, certificateByteCount / 2, certificateByteCount, len(whole) - 40} {
		if err := os.WriteFile(first.ClientCertificateFile, whole[:byteCount], 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := newTlsPublisher(backend, nil).publish(t.Context(), settings)
		if err != nil {
			t.Fatalf("a publish beside a file cut at %d bytes: %v", byteCount, err)
		}
		encoded, err := os.ReadFile(result.ClientCertificateFile)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := tlsPublishClientCertificatePin(encoded)
		if got == nil || bytes.Equal(got, pin) || !bytes.Equal(got, backend.lastStoredAction.Action.GetLinkSpkiSha256()) {
			t.Errorf("after a file cut at %d bytes the file's key is not the pinned new one", byteCount)
		}
	}
}

func TestTlsUnpublishEndsTheListenerAndRevokesTheGrant(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); err != nil {
		t.Fatal(err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 0, SidecarActMcp); err != nil {
		t.Fatal(err)
	}
	if !backend.endpoints[0].closed || len(publisher.list()) != 0 {
		t.Errorf("the listener outlived its unpublish")
	}
	if len(backend.revoked) != 1 || !bytes.Equal(backend.revoked[0], backend.grantId) || backend.revokeOrigins[0] != SidecarActMcp {
		t.Errorf("revoked %x from %v", backend.revoked, backend.revokeOrigins)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActMcp); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("a second unpublish: %v", err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 80, SidecarActMcp); !errors.Is(err, ErrTlsPublishInvalid) {
		t.Errorf("an unpublish on a port outside the four: %v", err)
	}

	// a publish under a standing grant leaves the grant, which is the config's
	standing, standingBackend, standingTarget := newTlsPublishTest(t)
	standingBackend.standing = true
	result, err := standing.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: standingTarget})
	if err != nil || len(result.GrantId) != 0 {
		t.Fatalf("a publish under a standing grant: %+v, %v", result, err)
	}
	if err := standing.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil || len(standingBackend.revoked) != 0 || !standingBackend.endpoints[0].closed {
		t.Errorf("an unpublish under a standing grant: %v, revoked %d", err, len(standingBackend.revoked))
	}

	// closing the publisher ends listeners and revokes nothing
	closing, closingBackend, closingTarget := newTlsPublishTest(t)
	closingBackend.approve()
	if _, err := closing.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: closingTarget}); err != nil {
		t.Fatal(err)
	}
	closing.close()
	if !closingBackend.endpoints[0].closed || len(closingBackend.revoked) != 0 || len(closing.list()) != 0 {
		t.Errorf("a closed publisher left a listener or revoked a grant")
	}
}

func TestSidecarWithNoTlsComponentPublishesNothing(t *testing.T) {
	sidecar := newTestSidecar(t)
	if _, err := sidecar.PublishTls(t.Context(), &TlsPublishSettings{Host: "blog", Target: "8080"}); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("publish: %v", err)
	}
	if err := sidecar.UnpublishTls(t.Context(), "blog", 0, SidecarActConfirmed); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("unpublish: %v", err)
	}
	if hosts := sidecar.TlsPublishedHosts(); len(hosts) != 0 {
		t.Errorf("published hosts %v", hosts)
	}
}

func TestSidecarTlsPublishBackendRefusesWithoutItsParts(t *testing.T) {
	// what the daemon's composition has not given, a publish does not do
	backend := &sidecarTlsPublishBackend{sidecar: newTestSidecar(t)}
	if _, err := backend.clientNames(); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("client names: %v", err)
	}
	if _, err := backend.grantAction(t.Context(), &protocol.CanonicalAction{}, &AclGrantRequest{}, time.Time{}); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("grant action: %v", err)
	}
	if err := backend.revokeGrant(t.Context(), make([]byte, sha256.Size), SidecarActConfirmed); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("revoke: %v", err)
	}
	if _, err := backend.clientCertificateDirectory(); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("client-certificate directory: %v", err)
	}
	if _, _, err := backend.identity(); err == nil {
		t.Errorf("an unenrolled sidecar has an identity")
	}
	if backend.standingGrant(&StoredCanonicalAction{}, time.Time{}) {
		t.Error("a standing grant with no grant filer")
	}
	if grantId, stands := backend.priorGrant(&StoredCanonicalAction{}, nil, nil, nil, time.Time{}); grantId != nil || stands {
		t.Error("a prior grant with no grant filer")
	}
	if backend.config() != nil {
		t.Error("a config to wait on with no config follower")
	}
}

// A publish's front writes its visitors' receipts into the record of the component it runs under, as an app listener's
// does, and one whose record does not open is refused before it registers: who visited is what a person's record owes.
func TestSidecarTlsPublishFrontHasTheComponentsRecord(t *testing.T) {
	fixture := newTlsCertFixture(t)
	component, _ := newTlsListenTestComponent(t, fixture, &testTlsListenRegistrations{edgeNetworkId: NewId()})
	sidecar := newTlsListenTestSidecar(t, newTlsTestClock())
	sockets := newTestListenFixtureIn(t, testNetworkId)
	// a tls/ listen asks for its grant, which a fixture with no engine cannot file
	sockets.component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
		return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
	}
	leg := sidecar.leg.(*sidecarConnectLeg)
	leg.components = append(leg.components, sockets.component, component)
	backend := &sidecarTlsPublishBackend{sidecar: sidecar}
	target := &TlsFrontTarget{
		Name:         tlsFrontTestName,
		ServerNames:  []string{tlsFrontTestServerName},
		AppMode:      "http",
		LocalAddress: "127.0.0.1:8080",
	}
	settings := TlsFrontListenSettings(target, true)

	component.record = func() (RecordWriter, error) { return nil, ErrSidecarStoreLocked }
	if _, err := backend.serve(t.Context(), target, settings); !errors.Is(err, ErrSidecarStoreLocked) || len(sockets.service.pages) != 0 {
		t.Fatalf("a publish with no record to write to: %v, %d registrations", err, len(sockets.service.pages))
	}

	writer := newTlsReachTestWriter(t)
	component.record = func() (RecordWriter, error) { return writer, nil }
	endpoint, err := backend.serve(t.Context(), target, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { endpoint.Close() })
	if reach := endpoint.(*sidecarTlsPublishEndpoint).front.reach; reach == nil || reach.writer != RecordWriter(writer) {
		t.Errorf("the publish's front writes its receipts through %+v", reach)
	}
}

// A config whose follow never reaches the position asked, until its waiter's context ends.
type tlsPublishStuckConfig struct {
	waited int
}

func (self *tlsPublishStuckConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	self.waited += 1
	<-ctx.Done()
	return nil, ctx.Err()
}

// A publish's grant the engine does not hold answers uncertain, naming the grant, and its listen does not run: with no
// receipt, with no config to wait on, and with a config whose follow does not reach the receipt's position within
// PublishGrantLandTimeout, here none at all. The publish's grant effect waits as AclGrantFiler.awaitGrant does, the one
// wait it shares with the listens, on the backend's config and the tls settings' timeout.
func TestTlsPublishGrantWaitAnswersUncertainWithoutItsGrant(t *testing.T) {
	running := newTestSidecar(t)
	backend := &sidecarTlsPublishBackend{
		sidecar: running,
		args:    &TlsPublishArgs{Grants: NewAclGrantFiler(running, NewAclEngine(tlsCertTestId("a publishing sidecar"), nil, nil, nil))},
	}
	grantId := make([]byte, sha256.Size)
	grantId[0] = 0x5a
	// the wait the publish's grant effect runs once its GrantActivate's post answers with pin
	confirm := func(pin *bridge.AuthPin) error {
		t.Helper()
		effect, ok := backend.grantEffect(&StoredCanonicalAction{}).(*aclGrantEffect)
		if !ok || effect.confirm == nil {
			t.Fatal("the publish's grant effect waits on nothing")
		}
		return effect.confirm(t.Context(), pin, nil, grantId)
	}
	named := func(err error) bool {
		var unconfirmed *AclGrantUnconfirmedError
		return errors.Is(err, ErrAclGrantUnconfirmed) && errors.As(err, &unconfirmed) && bytes.Equal(unconfirmed.GrantId, grantId)
	}
	if err := confirm(nil); !named(err) {
		t.Errorf("no receipt: %v", err)
	}
	receipt := &bridge.AuthPin{Version: 3, Chain: make([]byte, sha256.Size)}
	if err := confirm(receipt); !named(err) {
		t.Errorf("no config to wait on: %v", err)
	}
	stuck := &tlsPublishStuckConfig{}
	settings := DefaultSidecarTlsSettings()
	settings.PublishGrantLandTimeout = 0
	backend.args.Config, backend.settings = stuck, settings
	if err := confirm(receipt); !named(err) || !errors.Is(err, context.DeadlineExceeded) || stuck.waited != 1 {
		t.Errorf("a follow that does not reach the receipt: %v, waited %d times", err, stuck.waited)
	}
	// the publish's answer for that use's outcome is unavailable, the grant named
	outcome := &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: confirm(receipt)}
	if err := tlsPublishOutcomeError(outcome); !errors.Is(err, ErrTlsPublishUnavailable) || !named(err) {
		t.Errorf("the publish's answer: %v", err)
	}
}

// An end a tool names reaches the request as it is, so the same publish asked again asks the same end; an end and a
// time from now together, and an end not ahead, are refused before anything is filed; and a use that came to not_done
// refuses the publish while an uncertain one answers unavailable, neither listening.
func TestTlsPublishEndAndOutcome(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	end := backend.current.Add(90 * time.Minute)
	for _, settings := range []*TlsPublishSettings{
		{Host: "blog", Target: target, Expires: time.Hour, ExpiresAt: end},
		{Host: "blog", Target: target, ExpiresAt: backend.current},
	} {
		if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishInvalid) {
			t.Errorf("expires %s and end %s: %v", settings.Expires, settings.ExpiresAt, err)
		}
	}
	if backend.grantCount != 0 || len(backend.authorized) != 0 {
		t.Fatalf("a refused end filed: %d grants built, %d authorized", backend.grantCount, len(backend.authorized))
	}
	settings := &TlsPublishSettings{Host: "blog", Target: target, ExpiresAt: end}
	if _, err := publisher.publish(t.Context(), settings); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatalf("the first publish: %v", err)
	}
	if backend.lastStoredAction.Action.GetExpiresMillis() != end.UnixMilli() {
		t.Errorf("the request asks %d, not the end %d", backend.lastStoredAction.Action.GetExpiresMillis(), end.UnixMilli())
	}
	backend.current = backend.current.Add(time.Minute)
	if _, err := publisher.publish(t.Context(), settings); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatalf("the publish asked again: %v", err)
	}
	if !bytes.Equal(backend.authorized[0].Canonical, backend.authorized[1].Canonical) {
		t.Error("the publish asked again with the same end presented another action")
	}

	backend.approve()
	for _, c := range []struct {
		state ApprovalOutcomeState
		want  error
	}{
		{state: ApprovalOutcomeNotDone, want: ErrSidecarEffectNotDone},
		{state: ApprovalOutcomeUncertain, want: ErrTlsPublishUnavailable},
	} {
		backend.outcomeState = c.state
		if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.state, err)
		}
	}
	if len(backend.endpoints) != 0 || backend.certificates != 0 || len(publisher.list()) != 0 {
		t.Errorf("a publish whose grant did not activate listened: %d endpoints", len(backend.endpoints))
	}
}

// --sign-in publishes under accounts, and a publish's open routes and visitors-pay mode ride its action at version 6,
// which the stored action parses, its result naming both; a publish setting neither keeps version 1 and leaves both
// unset (owner decisions 811, 812; QD-1510).
func TestTlsPublishSignInFieldsRideTheAction(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{
		Host: "blog", Target: target, SignIn: true, OpenRoutes: true, VisitorPays: TlsPublishVisitorPaysAsk,
	})
	if err != nil {
		t.Fatal(err)
	}
	action := backend.lastStoredAction.Action
	if action.GetVersion() != canonicalActionVersionTlsSignIn || action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS) ||
		!action.GetOpenRoutes() || action.GetVisitorPays() != uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK) {
		t.Errorf("the action %+v", action)
	}
	if result.Audience != TlsPublishAudienceAccounts || !result.OpenRoutes || result.VisitorPays != TlsPublishVisitorPaysAsk {
		t.Errorf("result %+v", result)
	}
	// --sign-in under --audience's choice, invited, with visitors paying and every route required
	invited, invitedBackend, invitedTarget := newTlsPublishTest(t)
	invitedBackend.approve()
	result, err = invited.publish(t.Context(), &TlsPublishSettings{
		Host: "team", Target: invitedTarget, SignIn: true, Audience: TlsPublishAudienceInvited, VisitorPays: TlsPublishVisitorPaysRequired,
	})
	if err != nil {
		t.Fatal(err)
	}
	action = invitedBackend.lastStoredAction.Action
	if action.GetVersion() != canonicalActionVersionTlsSignIn || action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_INVITED) ||
		action.GetOpenRoutes() || action.GetVisitorPays() != uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED) {
		t.Errorf("the invited action %+v", action)
	}
	if result.OpenRoutes || result.VisitorPays != TlsPublishVisitorPaysRequired {
		t.Errorf("the invited result %+v", result)
	}
	// visitors pay off and no open routes: version 1, both unset, whoever asks it
	for _, settings := range []*TlsPublishSettings{
		{Host: "wiki", SignIn: true},
		{Host: "wiki", SignIn: true, VisitorPays: TlsPublishVisitorPaysOff},
		{Host: "wiki", Audience: TlsPublishAudienceAccounts},
	} {
		plain, plainBackend, plainTarget := newTlsPublishTest(t)
		plainBackend.approve()
		settings.Target = plainTarget
		result, err := plain.publish(t.Context(), settings)
		if err != nil {
			t.Fatal(err)
		}
		action := plainBackend.lastStoredAction.Action
		if action.GetVersion() != 1 || action.GetOpenRoutes() || action.GetVisitorPays() != 0 || action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS) {
			t.Errorf("%+v: the action %+v", settings, action)
		}
		if result.VisitorPays != TlsPublishVisitorPaysOff || result.OpenRoutes {
			t.Errorf("%+v: result %+v", settings, result)
		}
	}
}

// The sign-in fields are refused where §13.7 gives them no meaning, before anything is filed: --sign-in under link,
// public or --tcp; visitors paying or open routes under link, public or raw; a visitors-pay mode that is none.
func TestTlsPublishSignInRefusesBeforeAnyFiling(t *testing.T) {
	cases := []struct {
		name     string
		settings *TlsPublishSettings
	}{
		{name: "sign-in under link", settings: &TlsPublishSettings{Host: "blog", SignIn: true, Audience: TlsPublishAudienceLink}},
		{name: "sign-in under public", settings: &TlsPublishSettings{Host: "blog", SignIn: true, Audience: TlsPublishAudiencePublic}},
		{name: "sign-in with --tcp", settings: &TlsPublishSettings{Host: "blog", SignIn: true, Tcp: true}},
		{name: "sign-in with --tcp under public", settings: &TlsPublishSettings{Host: "blog", SignIn: true, Tcp: true, Audience: TlsPublishAudiencePublic}},
		{name: "visitors pay under link", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudienceLink, VisitorPays: TlsPublishVisitorPaysAsk}},
		{name: "visitors pay under public", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudiencePublic, VisitorPays: TlsPublishVisitorPaysRequired}},
		{name: "visitors pay on raw", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudiencePublic, Tcp: true, VisitorPays: TlsPublishVisitorPaysAsk}},
		{name: "a visitors-pay mode that is none", settings: &TlsPublishSettings{Host: "blog", SignIn: true, VisitorPays: "sometimes"}},
		{name: "open routes under link", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudienceLink, OpenRoutes: true}},
		{name: "open routes under public", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudiencePublic, OpenRoutes: true}},
		{name: "open routes on raw", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudienceLink, Tcp: true, OpenRoutes: true}},
		{name: "accounts on raw", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudienceAccounts, Tcp: true}},
		{name: "invited on raw", settings: &TlsPublishSettings{Host: "blog", Audience: TlsPublishAudienceInvited, Tcp: true}},
	}
	for _, c := range cases {
		publisher, backend, target := newTlsPublishTest(t)
		backend.approve()
		c.settings.Target = target
		if _, err := publisher.publish(t.Context(), c.settings); !errors.Is(err, ErrTlsPublishInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
		if backend.grantCount != 0 || len(backend.authorized) != 0 || len(backend.endpoints) != 0 {
			t.Errorf("%s: something was filed or served", c.name)
		}
	}
	// visitors pay off under link is no field at all, and passes
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, Audience: TlsPublishAudienceLink, VisitorPays: TlsPublishVisitorPaysOff}); err != nil {
		t.Errorf("off under link: %v", err)
	}
}

// A publish asked again with other sign-in fields asks afresh: its action is kept by them, so a request filed with one
// visitors-pay mode or open routes is never what another asks, and asking one never takes the place another's kept
// action holds (GrantActionKeeper). The clock moves between asks, so a fresh action asks a later end than the kept.
func TestTlsPublishSignInFieldsKeyTheKeptAction(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	asks := []*TlsPublishSettings{
		{Host: "blog", Target: target, SignIn: true, VisitorPays: TlsPublishVisitorPaysAsk},
		{Host: "blog", Target: target, SignIn: true, VisitorPays: TlsPublishVisitorPaysRequired},
		{Host: "blog", Target: target, SignIn: true, VisitorPays: TlsPublishVisitorPaysRequired, OpenRoutes: true},
	}
	for _, settings := range asks {
		backend.current = backend.current.Add(time.Minute)
		if _, err := publisher.publish(t.Context(), settings); !errors.As(err, new(*ApprovalPendingError)) {
			t.Fatalf("%+v: %v", settings, err)
		}
	}
	if len(backend.authorized) != 3 {
		t.Fatalf("%d authorized", len(backend.authorized))
	}
	seen := [][]byte{}
	for i, authorized := range backend.authorized {
		stored, err := ParseStoredCanonicalAction(authorized.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		action := stored.Action
		wantPays, _ := tlsPublishVisitorPaysOf(asks[i].VisitorPays)
		if protocol.AclVisitorPays(action.GetVisitorPays()) != wantPays || action.GetOpenRoutes() != asks[i].OpenRoutes {
			t.Errorf("ask %d presented %+v", i, action)
		}
		if slices.ContainsFunc(seen, func(canonical []byte) bool { return bytes.Equal(canonical, authorized.Canonical) }) {
			t.Errorf("ask %d presented an earlier action", i)
		}
		seen = append(seen, authorized.Canonical)
	}
	// the first asked again finds its own kept action, the others asked since having taken no place of its
	backend.current = backend.current.Add(time.Minute)
	if _, err := publisher.publish(t.Context(), asks[0]); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatal(err)
	}
	if !bytes.Equal(backend.authorized[3].Canonical, backend.authorized[0].Canonical) {
		t.Error("the first publish asked again presented another action")
	}
}

// A publish asked with no end files a grant that has none and says no time, and one asked for an hour ends after an hour,
// also where the network lets a name stay. What the plan doesn't hold, and more than a month for an agent, is refused
// before anybody is asked.
func TestTlsPublishLastsAsAskedAndNoLongerThanThePlan(t *testing.T) {
	day := 24 * time.Hour
	runId, agentId := tlsCertTestId("a run"), tlsCertTestId("an agent")
	for name, c := range map[string]struct {
		plan    time.Duration
		expires time.Duration
		runId   *Id
		agentId *Id
		refused bool
	}{
		"no end":                             {expires: AclMaxExpiryNone},
		"an hour":                            {expires: time.Hour},
		"a month":                            {expires: 30 * day},
		"no end on Community":                {plan: 7 * day, expires: AclMaxExpiryNone, refused: true},
		"a month on Community":               {plan: 7 * day, expires: 30 * day, refused: true},
		"a week on Community":                {plan: 7 * day, expires: 7 * day},
		"two days in a network's first days": {plan: day, expires: 2 * day, refused: true},
		"a day in a network's first days":    {plan: day, expires: day},
		"no end for a run":                   {expires: AclMaxExpiryNone, runId: &runId, refused: true},
		"no end for an agent":                {expires: AclMaxExpiryNone, agentId: &agentId, refused: true},
		"a month for an agent":               {expires: 30 * day, runId: &runId, agentId: &agentId},
		"a month for an agent on Community":  {plan: 7 * day, expires: 30 * day, runId: &runId, agentId: &agentId, refused: true},
	} {
		publisher, backend, target := newTlsPublishTest(t)
		backend.approve()
		backend.plan = c.plan
		result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, Expires: c.expires, RunId: c.runId, AgentId: c.agentId})
		if c.refused {
			if !errors.Is(err, ErrTlsPublishInvalid) || backend.grantCount != 0 || len(backend.authorized) != 0 {
				t.Errorf("%s: %v, %d grants built, %d asked", name, err, backend.grantCount, len(backend.authorized))
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		asked := backend.lastStoredAction.Action.GetExpiresMillis()
		if c.expires == AclMaxExpiryNone {
			if asked != AclGrantNoEnd(backend.current).UnixMilli() || !result.Expires.IsZero() {
				t.Errorf("%s: asks until %d and says %s", name, asked, result.Expires)
			}
		} else if end := backend.current.Add(c.expires); asked != end.UnixMilli() || !result.Expires.Equal(end) {
			t.Errorf("%s: asks until %d and says %s, not %s", name, asked, result.Expires, end)
		}
	}
}

// The longest that a public name holds, as the sockets service holds its registration.
func TestPublishPlanLongest(t *testing.T) {
	now := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	ahead, over := now.Add(time.Hour), now
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		limits *QuotaLimits
		want   time.Duration
	}{
		"Community":                      {limits: &QuotaLimits{Tier: "free"}, want: 7 * day},
		"Community in its first days":    {limits: &QuotaLimits{Tier: "free", FirstDaysEndTime: &ahead}, want: day},
		"Community after its first days": {limits: &QuotaLimits{Tier: "free", FirstDaysEndTime: &over}, want: 7 * day},
		"Pro":                            {limits: &QuotaLimits{Tier: "pro"}},
		"Pro in its first days":          {limits: &QuotaLimits{Tier: "pro", FirstDaysEndTime: &ahead}, want: day},
		"Team after its first days":      {limits: &QuotaLimits{Tier: "team", FirstDaysEndTime: &over}},
		"a plan that can't be read":      {want: 7 * day},
	} {
		for kind, settings := range map[string]*SidecarAclWriterSettings{"defaults": DefaultSidecarSettings().AclWriter, "none set": {}} {
			if got := settings.publishPlanLongest(c.limits, now); got != c.want {
				t.Errorf("%s, %s: %s, not %s", name, kind, got, c.want)
			}
		}
	}
}
