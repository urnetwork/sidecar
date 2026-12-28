//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// Serving program shares (DESIGN-COMPUTE §29.11; PROG-M13-16): the share server's pass registers each host its active
// shares name as a system publish on the tls component, through the real front on the issued certificate, and its
// page answers a visitor as §29.11's routes say. The source stands in for the vault and the compute policy
// (ProgramStore's reads are program_share_serve_vault_test.go's), and the archive is a real frozen .agentx read by
// the one reader and renderer.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vault and policy a share server reads, in memory: the active shares, each share's frozen bytes by its SHA-256,
// and programs.share.
type testProgramShareSource struct {
	stateLock sync.Mutex
	shares    []*ProgramCommunityShare
	frozen    map[[sha256.Size]byte][]byte
	mode      protocol.ProgramsShareMode
	modeErr   error
	// whose vault it is, for the statement of a host
	memberId  Id
	sharesErr error
	// how many times the shares were read
	reads int
	// where set, the file's bytes come in this many pieces, each told to sent before it goes
	pieces int
	sent   func(index int)
}

// See programShareSource.
func (self *testProgramShareSource) Shares(ctx context.Context) (*ProgramCommunityShares, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	if self.sharesErr != nil {
		return nil, self.sharesErr
	}
	return &ProgramCommunityShares{MemberId: self.memberId, Shares: slices.Clone(self.shares)}, nil
}

// See programShareSource: the bytes held under the body's SHA-256, checked as ProgramStore.ShareFrozen checks them.
func (self *testProgramShareSource) Frozen(ctx context.Context, share *protocol.ProgramShareBody) (*ProgramShareFrozen, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, ok := self.frozen[[sha256.Size]byte(share.GetAgentxSha256())]
	if !ok {
		return nil, ErrProgramShareFrozenUnavailable
	}
	frozen := newProgramShareFrozenOf(content)
	if self.pieces != 0 {
		frozen.pieces = nil
		sent := self.sent
		for index := range self.pieces {
			piece := content[index*len(content)/self.pieces : (index+1)*len(content)/self.pieces]
			frozen.pieces = append(frozen.pieces, func() ([]byte, error) {
				sent(index)
				return piece, nil
			})
		}
	}
	return frozen, nil
}

// See programShareSource.
func (self *testProgramShareSource) Mode() (protocol.ProgramsShareMode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.mode, self.modeErr
}

// Holds archive under its digest and adds an active share of it on host for the network's members, created at
// createdMillis; its id.
func (self *testProgramShareSource) add(host string, archive []byte, description string, history bool, createdMillis int64) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	digest := sha256.Sum256(archive)
	if self.frozen == nil {
		self.frozen = map[[sha256.Size]byte][]byte{}
	}
	self.frozen[digest] = archive
	shareId := NewId().Bytes()
	self.shares = append(self.shares, &ProgramCommunityShare{EntryId: NewId(), Audience: ProgramShareAudienceTeam, Body: &protocol.ProgramShareBody{
		ShareId: shareId, ProgramId: NewId().Bytes(), Host: host, Piece: ProgramSharePieceWhole, History: history,
		AgentxSha256: digest[:], AgentxSize: uint64(len(archive)), BlobEntryIds: [][]byte{NewId().Bytes()},
		Description: description, CreatedMillis: createdMillis,
	}})
	return programShareIdText(shareId)
}

// Names audience in the record of the share whose id is id, as the approval's effect does.
func (self *testProgramShareSource) setAudience(id string, audience uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index, share := range self.shares {
		if programShareIdText(share.Body.GetShareId()) == id {
			body := proto.Clone(share.Body).(*protocol.ProgramShareBody)
			body.Audience = audience
			// what its line gives (programCommunityShareLine): anyone alone widens it past the team
			lineAudience := ProgramShareAudienceTeam
			if audience == ProgramShareAudienceAnyone {
				lineAudience = ProgramShareAudienceAnyone
			}
			self.shares[index] = &ProgramCommunityShare{EntryId: share.EntryId, Body: body, Audience: lineAudience}
		}
	}
}

// Takes the share whose id is id out of the active shares, as its revocation does.
func (self *testProgramShareSource) revoke(id string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.shares = slices.DeleteFunc(self.shares, func(share *ProgramCommunityShare) bool {
		return programShareIdText(share.Body.GetShareId()) == id
	})
}

// Gives the line of the share whose id is id audience, its record left as it is, as the line in the vault reads after a
// new share or a narrowing.
func (self *testProgramShareSource) setLineAudience(id string, audience uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index, share := range self.shares {
		if programShareIdText(share.Body.GetShareId()) == id {
			// never the one a request holds
			self.shares[index] = &ProgramCommunityShare{EntryId: share.EntryId, Body: share.Body, Audience: audience}
		}
	}
}

// Has the file come in pieces, each told to sent before it goes.
func (self *testProgramShareSource) setPieces(pieces int, sent func(index int)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pieces, self.sent = pieces, sent
}

// Sets programs.share.
func (self *testProgramShareSource) setMode(mode protocol.ProgramsShareMode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mode = mode
}

// How many reads of the shares so far.
func (self *testProgramShareSource) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// Publishes each host on a test tls component as serveProgramSharePublish does on a Sidecar's: the system publish's
// composition, registering through the test registrar only while held says so, as ListenProgramSharePublish does.
type testProgramSharePublisher struct {
	t             *testing.T
	component     *TlsComponent
	parts         *tlsListenParts
	registrations *testTlsListenRegistrations
	clock         Clock

	stateLock sync.Mutex
	// each publish by host, the newest
	publishes map[string]*TlsSystemPublish
	// each registration by host, the newest
	hostRegistrations map[string]*testTlsListenRegistration
	// what each host's registration says that it was made from, the newest
	origins map[string]*ProgramShareHostOrigin
	// what the sockets service answers every registration with, nil to take it
	refusal error
}

// See programSharePublisher.
func (self *testProgramSharePublisher) Publish(ctx context.Context, host string, origin *ProgramShareHostOrigin, handler http.Handler, policy TlsFrontPolicy, held func(now time.Time) bool) (io.Closer, error) {
	refusal := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.origins[host] = origin
		return self.refusal
	}()
	if refusal != nil {
		return nil, refusal
	}
	parts := *self.parts
	parts.Policy = policy
	parts.Register = func(ctx context.Context, address string, settings *SocketListenSettings) (tlsListenRegistration, error) {
		if !held(self.clock.Now()) {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
		registration, err := self.registrations.register(ctx, address, settings)
		if err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.hostRegistrations[host] = registration.(*testTlsListenRegistration)
		return registration, nil
	}
	publish, err := self.component.serveSystemPublishAs(ctx, host, handler, nil, &parts)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.publishes[host] = publish
	return publish, nil
}

// See programSharePublisher: the device's config as the test policy holds it.
func (self *testProgramSharePublisher) ConfigPolicy() TlsFrontPolicy {
	return self.parts.Policy
}

// See programSharePublisher.
func (self *testProgramSharePublisher) NetworkName(ctx context.Context) string {
	return "example-network"
}

// The newest publish and registration of host.
func (self *testProgramSharePublisher) of(host string) (*TlsSystemPublish, *testTlsListenRegistration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.publishes[host], self.hostRegistrations[host]
}

// A share server over a test tls component holding the network's issued certificate, its passes run by hand.
type testProgramShareWorld struct {
	t         *testing.T
	fixture   *tlsCertFixture
	source    *testProgramShareSource
	publisher *testProgramSharePublisher
	server    *ProgramShareServer
	// the device's config policy, which answers membership
	config   *tlsFrontTestPolicy
	host     string
	memberId Id
}

func newTestProgramShareWorld(t *testing.T) *testProgramShareWorld {
	t.Helper()
	return newTestProgramShareWorldOf(t, &testProgramShareSource{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE}, NewId())
}

// A world whose server reads source, the vault of memberId: two such worlds are two of one member's devices.
func newTestProgramShareWorldOf(t *testing.T, source *testProgramShareSource, memberId Id) *testProgramShareWorld {
	t.Helper()
	fixture := newAttachedTlsCertFixture(t)
	fixture.ensureIssued()
	registrations := &testTlsListenRegistrations{edgeNetworkId: NewId()}
	component, parts := newTlsListenTestComponent(t, fixture, registrations)
	host, err := ProgramCommunityShareHost(memberId, StorageStoreRef{Mode: StorageModeNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	world := &testProgramShareWorld{
		t:        t,
		fixture:  fixture,
		source:   source,
		config:   parts.Policy.(*tlsFrontTestPolicy),
		host:     host,
		memberId: memberId,
	}
	world.publisher = &testProgramSharePublisher{
		t: t, component: component, parts: parts, registrations: registrations, clock: fixture.clock,
		publishes: map[string]*TlsSystemPublish{}, hostRegistrations: map[string]*testTlsListenRegistration{},
		origins: map[string]*ProgramShareHostOrigin{},
	}
	world.server, err = newProgramShareServer(t.Context(), &programShareServerArgs{
		Source: world.source, Publisher: world.publisher, Clock: fixture.clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.server.Close)
	return world
}

// The host's DNS name under the fixture's network.
func (self *testProgramShareWorld) serverName(host string) string {
	return host + "." + tlsCertTestLabel + "." + tlsCertTestRoot
}

// A visitor's client for host's newest registration.
func (self *testProgramShareWorld) client(host string) *http.Client {
	self.t.Helper()
	_, registration := self.publisher.of(host)
	if registration == nil {
		self.t.Fatalf("no registration for the host")
	}
	serverName := self.serverName(host)
	grantExpire := self.fixture.clock.Now().Add(24 * time.Hour)
	return tlsListenTestClient(self.t, serverName, func() net.Conn {
		return tlsListenTestVisit(self.t, registration, serverName, grantExpire)
	})
}

// A request for path on host, a top-level navigation, carrying session where it is not "".
func (self *testProgramShareWorld) request(host string, path string, session string, navigation bool) *http.Request {
	self.t.Helper()
	request := tlsListenTestRequest(self.t, self.serverName(host), path)
	if navigation {
		request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteNone)
		request.Header.Set(tlsHttpHeaderFetchMode, tlsFetchModeNavigate)
		request.Header.Set(tlsHttpHeaderFetchDest, tlsFetchDestDocument)
	} else {
		request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
		request.Header.Set(tlsHttpHeaderFetchMode, "cors")
		request.Header.Set(tlsHttpHeaderFetchDest, "empty")
	}
	if session != "" {
		request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
	}
	return request
}

// A members session of a member of this network on host's front, the member active in the device's config.
func (self *testProgramShareWorld) memberSession(host string) string {
	self.t.Helper()
	visitorId := NewId()
	self.config.stateLock.Lock()
	if self.config.members == nil {
		self.config.members = map[Id]bool{}
	}
	self.config.members[visitorId] = true
	self.config.stateLock.Unlock()
	return self.seal(host, &tlsSession{kind: tlsSessionKindMembers, memberId: visitorId, networkId: self.fixture.networkId})
}

// An account session of another network's user on host's front, signed in under accounts.
func (self *testProgramShareWorld) accountSession(host string) string {
	self.t.Helper()
	return self.networkAccountSession(host, NewId())
}

// An account session of networkId's user on host's front, signed in under accounts.
func (self *testProgramShareWorld) networkAccountSession(host string, networkId Id) string {
	self.t.Helper()
	return self.seal(host, &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: networkId,
		networkName: "visitor-network", audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS})
}

// session sealed on host's front for its origin.
func (self *testProgramShareWorld) seal(host string, session *tlsSession) string {
	self.t.Helper()
	publish, _ := self.publisher.of(host)
	if publish == nil {
		self.t.Fatal("no front for the host")
	}
	now := self.fixture.clock.Now()
	session.issueTime = now
	session.expireTime = now.Add(time.Hour)
	copy(session.sessionId[:], NewId().Bytes())
	value, err := publish.front.sessions.sealSession("https://"+self.serverName(host), session)
	if err != nil {
		self.t.Fatal(err)
	}
	return value
}

// A frozen archive with a declared plan and, where name is given, that JSON string as the program's name.
func testProgramShareServeArchive(t *testing.T, name string) []byte {
	t.Helper()
	return testProgramShareServeArchiveWithRole(t, name, "")
}

// testProgramShareServeArchive, where role is given that JSON string as the entry agent's role.
func testProgramShareServeArchiveWithRole(t *testing.T, name string, role string) []byte {
	t.Helper()
	members := testAgentxPreviewMembers()
	if role != "" {
		members[2].data = []byte(strings.Replace(string(members[2].data), `"role":"Entry"`, `"role":`+role, 1))
	}
	raw, _ := testAgentxTar(t, members, func(manifest []byte) []byte {
		if name != "" {
			manifest = []byte(strings.Replace(string(manifest), `"name": "Example"`, `"name": `+name, 1))
		}
		return testAgentxAppendManifestFields(manifest, `"work":{"goal":"Review synthetic records","steps":[{"id":"a","title":"Read the files","state":"todo"}]}`)
	})
	return testAgentxGzip(t, raw)
}

// The headers every answer of the share page carries (§29.11), and no cookie.
func requireProgramShareHeaders(t *testing.T, label string, response *http.Response) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'",
		"X-Robots-Tag":            "noindex, nofollow",
		"Referrer-Policy":         "no-referrer",
		"X-Content-Type-Options":  "nosniff",
		"Cache-Control":           "no-store",
	}
	for key, value := range want {
		if got := response.Header.Get(key); got != value {
			t.Errorf("%s: %s %q, want %q", label, key, got, value)
		}
	}
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("%s: set cookies %v", label, cookies)
	}
}

// A shared import's file is its reference alone (DESIGN-COMPUTE §43.5): its page has the name, the line it was shared with
// and the one agent it runs, and a signed-in visitor gets the reference that their own review checks.
func TestProgramShareServesAnImport(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	archive, err := settings.ExportImportReference(program.Import)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestProgramShareWorld(t)
	id := world.source.add(world.host, archive, "Folds the example's sheets.", false, time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC).UnixMilli())
	world.server.pass(t.Context())
	client := world.client(world.host)
	response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("an import's page: %d", response.StatusCode)
	}
	requireProgramShareHeaders(t, "/<id>", response)
	for _, want := range []string{program.Name, "Folds the example&#39;s sheets.", "Sign in with URnetwork", "where it comes from"} {
		if !strings.Contains(body, want) {
			t.Errorf("an import's page lacks %q", want)
		}
	}
	session := world.memberSession(world.host)
	response, body = tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", session, true))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("an import's graph: %d", response.StatusCode)
	}
	for _, want := range []string{program.Import.Fields.Source, program.Import.Fields.Commit, "Import", "Download"} {
		if !strings.Contains(body, want) {
			t.Errorf("an import's graph lacks %q", want)
		}
	}
	for _, private := range []string{program.Import.Enclave, program.Import.Snapshot} {
		if private == "" || strings.Contains(body, private) {
			t.Error("the graph names the sharer's enclave or its snapshot")
		}
	}
	response, body = tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/program.agentx", session, true))
	if response.StatusCode != http.StatusOK || body != string(archive) {
		t.Fatalf("an import's file: %d, %d bytes of %d", response.StatusCode, len(body), len(archive))
	}
}

// The recorded direct path (PROG-M13-16's first path): a member's active share in the vault registers its host as a
// system publish, through the real front on the network's issued certificate, and the page answers as §29.11 says:
// anyone with the link sees the description and Sign in, the graph and the file send a visitor with no session to edge
// login, a signed-in visitor of the share's audience sees the graph with the declared steps and gets the frozen bytes
// for Import and Download, and "/", an unknown share and any other path answer 404, every answer with the page's
// headers.
func TestProgramShareServeDirectPath(t *testing.T) {
	world := newTestProgramShareWorld(t)
	archive := testProgramShareServeArchive(t, "")
	id := world.source.add(world.host, archive, "Reviews the example's files.", true, time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC).UnixMilli())
	world.server.pass(t.Context())
	if hosts := world.server.Hosts(); !slices.Equal(hosts, []string{world.host}) {
		t.Fatalf("serving %v", hosts)
	}
	if world.publisher.registrations.count() != 1 || world.publisher.registrations.addresses[0] != "tls/443/"+world.host {
		t.Fatalf("registered %v", world.publisher.registrations.addresses)
	}
	if settings := world.publisher.registrations.settings[0]; settings.AppMode != "http" || settings.Decision != nil {
		t.Errorf("the registration's settings %+v", settings)
	}
	client := world.client(world.host)

	// anyone with the link
	response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true))
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("/<id>: %d %s", response.StatusCode, response.Header.Get("Content-Type"))
	}
	requireProgramShareHeaders(t, "/<id>", response)
	for _, want := range []string{"Example", "Reviews the example&#39;s files.", "<dd>2</dd>", "2026-12-16", "example-network",
		`href="/` + id + `/graph"`, "Sign in with URnetwork", `href="/` + id + `/share.css"`,
		"Members only. The account must belong to <bdi>example-network</bdi>.", testProgramShareSees} {
		if !strings.Contains(body, want) {
			t.Errorf("/<id> lacks %q", want)
		}
	}
	if strings.Contains(body, "program-share-graph-data") || strings.Contains(body, "Read the files") || strings.Contains(body, "program.agentx") {
		t.Error("/<id> shows the signed-in page's graph, steps or file")
	}

	// the graph and the file need a session: a navigation goes to edge login, a fetch gets 401
	for _, path := range []string{"/" + id + "/graph", "/" + id + "/program.agentx"} {
		response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, "", true))
		if response.StatusCode != http.StatusFound || !strings.HasPrefix(response.Header.Get("Location"), tlsFrontTestIssuer+tlsEdgeLoginAuthorizePath) {
			t.Errorf("%s with no session: %d %s", path, response.StatusCode, response.Header.Get("Location"))
		}
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, "", false)); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s fetched with no session: %d", path, response.StatusCode)
		}
	}

	// signed in under the share's audience
	session := world.memberSession(world.host)
	response, body = tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", session, true))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("/<id>/graph signed in: %d %q", response.StatusCode, body)
	}
	requireProgramShareHeaders(t, "/<id>/graph", response)
	for _, want := range []string{`id="program-share-graph-data"`, `"name":"entry"`, `"name":"helper"`, `"kind":"launches"`, `"seen":2`,
		"Declared steps", "Review synthetic records", "Read the files", `href="/` + id + `/program.agentx"`,
		`href="/` + id + `/program.agentx?download=1"`, `src="/` + id + `/share.js"`, testProgramShareSees} {
		if !strings.Contains(body, want) {
			t.Errorf("/<id>/graph lacks %q", want)
		}
	}
	if entry, helper := strings.Index(body, `"name":"entry"`), strings.Index(body, `"name":"helper"`); entry < 0 || helper < entry {
		t.Error("the entry agent is not first")
	}
	response, body = tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/program.agentx", session, true))
	if response.StatusCode != http.StatusOK || body != string(archive) || response.Header.Get("Content-Type") != "application/vnd.urnetwork.agentx" ||
		response.Header.Get("Content-Disposition") != `inline; filename="program.agentx"` {
		t.Errorf("Import: %d %s %s, %d bytes", response.StatusCode, response.Header.Get("Content-Type"), response.Header.Get("Content-Disposition"), len(body))
	}
	requireProgramShareHeaders(t, "Import", response)
	response, body = tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/program.agentx?download=1", session, true))
	if response.StatusCode != http.StatusOK || body != string(archive) || response.Header.Get("Content-Disposition") != `attachment; filename="program.agentx"` {
		t.Errorf("Download: %d %s", response.StatusCode, response.Header.Get("Content-Disposition"))
	}

	// the page's own files, public
	for asset, mediaType := range map[string]string{"share.css": "text/css", "share.js": "text/javascript", "declared_steps.css": "text/css", "declared_steps.js": "text/javascript"} {
		response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/"+asset, "", false))
		if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), mediaType) || body == "" {
			t.Errorf("%s: %d %s", asset, response.StatusCode, response.Header.Get("Content-Type"))
		}
	}

	// the host lists nothing
	unknown := programShareIdText(NewId().Bytes())
	for _, path := range []string{"/", "/" + unknown, "/" + unknown + "/graph", "/" + id + "/", "/" + id + "/other", "/" + id + "/graph/x",
		"/" + strings.ToUpper(id), "/favicon.ico"} {
		response, body := tlsFrontTestDo(t, client, world.request(world.host, path, session, true))
		if response.StatusCode != http.StatusNotFound || strings.Contains(body, "Example") {
			t.Errorf("%s: %d", path, response.StatusCode)
		}
		requireProgramShareHeaders(t, path, response)
	}
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/", "", true)); response.StatusCode != http.StatusNotFound {
		t.Errorf("/ with no session: %d", response.StatusCode)
	}
}

// Two of one member's desktops, each running ur daemon over the member's vault, both register the share's host and
// serve it, so the edge may pick either (§29.11's Find picks one); a revocation answers 404 on both at the next
// request, and each withdraws at its next pass.
func TestProgramShareServeServedFromEitherOfTwoDesktops(t *testing.T) {
	source := &testProgramShareSource{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE}
	memberId := NewId()
	desktops := []*testProgramShareWorld{newTestProgramShareWorldOf(t, source, memberId), newTestProgramShareWorldOf(t, source, memberId)}
	archive := testProgramShareServeArchive(t, "")
	id := source.add(desktops[0].host, archive, "", false, 1)
	for index, desktop := range desktops {
		desktop.server.pass(t.Context())
		if hosts := desktop.server.Hosts(); !slices.Equal(hosts, []string{desktop.host}) {
			t.Fatalf("desktop %d serves %v", index, hosts)
		}
		client := desktop.client(desktop.host)
		response, body := tlsFrontTestDo(t, client, desktop.request(desktop.host, "/"+id+"/program.agentx", desktop.memberSession(desktop.host), true))
		if response.StatusCode != http.StatusOK || body != string(archive) {
			t.Errorf("desktop %d: %d, %d bytes", index, response.StatusCode, len(body))
		}
	}
	source.revoke(id)
	for index, desktop := range desktops {
		if response, _ := tlsFrontTestDo(t, desktop.client(desktop.host), desktop.request(desktop.host, "/"+id, "", true)); response.StatusCode != http.StatusNotFound {
			t.Errorf("desktop %d after the revocation: %d", index, response.StatusCode)
		}
		desktop.server.pass(t.Context())
		if len(desktop.server.Hosts()) != 0 {
			t.Errorf("desktop %d still serves", index)
		}
	}
}

// A share approved for anyone opens its graph and file to another network's signed-in account under programs.share's
// anyone and to members alone under team; one approved for the team takes members under both, and so does its whole host;
// one that names an audience this build does not know is not served (QD-1876). A host open to accounts signs a member in
// as an account too, so a members session has no place there.
func TestProgramShareServeKeepsTheApprovedAudience(t *testing.T) {
	const anyone, team = ProgramShareAudienceAnyone, ProgramShareAudienceTeam
	for _, row := range []struct {
		mode     protocol.ProgramsShareMode
		audience uint32
		account  bool
	}{
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, audience: anyone, account: true},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, audience: team},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, audience: anyone},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, audience: team},
	} {
		world := newTestProgramShareWorld(t)
		world.source.setMode(row.mode)
		id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
		world.source.setLineAudience(id, row.audience)
		world.server.pass(t.Context())
		client := world.client(world.host)
		member := world.memberSession(world.host)
		if row.account {
			member = world.networkAccountSession(world.host, world.fixture.networkId)
		}
		for _, path := range []string{"/graph", "/program.agentx"} {
			if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+path, member, true)); response.StatusCode != http.StatusOK {
				t.Errorf("%s, audience %d: a member at %s: %d", row.mode, row.audience, path, response.StatusCode)
			}
			response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+path, world.accountSession(world.host), false))
			if (response.StatusCode == http.StatusOK) != row.account {
				t.Errorf("%s, audience %d: another network's account at %s: %d", row.mode, row.audience, path, response.StatusCode)
			}
			if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+path, "", false)); response.StatusCode == http.StatusOK {
				t.Errorf("%s, audience %d: a signed-out visitor reached %s", row.mode, row.audience, path)
			}
		}
	}

	world := newTestProgramShareWorld(t)
	open := world.source.add(world.host, testProgramShareServeArchive(t, `"Open"`), "", false, 1)
	world.source.setLineAudience(open, anyone)
	closed := world.source.add(world.host, testProgramShareServeArchive(t, `"Closed"`), "", false, 2)
	world.source.setLineAudience(closed, team)
	world.server.pass(t.Context())
	client := world.client(world.host)
	for id, opens := range map[string]bool{open: true, closed: false} {
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", world.accountSession(world.host), false)); (response.StatusCode == http.StatusOK) != opens {
			t.Errorf("an account of another network on a host with an open share and a team's: %d, want it to open: %v", response.StatusCode, opens)
		}
	}
	world.source.setLineAudience(open, team+1)
	world.server.pass(t.Context())
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+open, "", true)); response.StatusCode != http.StatusNotFound {
		t.Errorf("a share for an audience this build does not know: %d", response.StatusCode)
	}
}

// A revoked share answers 404 at its next request, before any pass; the pass then withdraws the host, which no other
// active share names, closing its registration.
func TestProgramShareServeRevoked404AtNextRequest(t *testing.T) {
	world := newTestProgramShareWorld(t)
	id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	session := world.memberSession(world.host)
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", session, true)); response.StatusCode != http.StatusOK {
		t.Fatalf("before the revocation: %d", response.StatusCode)
	}
	world.source.revoke(id)
	for _, path := range []string{"/" + id, "/" + id + "/graph", "/" + id + "/program.agentx"} {
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, session, true)); response.StatusCode != http.StatusNotFound {
			t.Errorf("%s after the revocation: %d", path, response.StatusCode)
		}
	}
	_, registration := world.publisher.of(world.host)
	world.server.pass(t.Context())
	if hosts := world.server.Hosts(); len(hosts) != 0 {
		t.Errorf("still serving %v", hosts)
	}
	if _, err := registration.AcceptSocket(t.Context()); err == nil {
		t.Error("the withdrawn host's registration still accepts")
	}
}

// A share made on this device asks its share server for a pass at once, where the device runs one: a device that runs
// other components alone asks for none.
func TestProgramShareServeRefreshedByTheDevicesOwnShares(t *testing.T) {
	world := newTestProgramShareWorld(t)
	asked := func() bool {
		select {
		case <-world.server.refreshes:
			return true
		default:
			return false
		}
	}
	(&Sidecar{leg: &sidecarConnectLeg{components: []SidecarComponent{&EvsComponent{}}}}).refreshProgramShares()
	if asked() {
		t.Fatal("a device that serves no share asked for a pass")
	}
	device := &Sidecar{leg: &sidecarConnectLeg{components: []SidecarComponent{&EvsComponent{}, world.server}}}
	device.refreshProgramShares()
	device.refreshProgramShares()
	if !asked() {
		t.Fatal("no pass was asked for")
	}
	if asked() {
		t.Error("two shares before one pass asked for two")
	}
	// the device's own shares tell it of each share they make
	shares, err := newSidecarProgramShares(device)
	if err != nil {
		t.Fatal(err)
	}
	defer shares.unregister()
	if asked() {
		t.Fatal("making none asked for a pass")
	}
	if shares.made(); !asked() {
		t.Error("a share the device made asked for no pass")
	}
}

// Each host registers with what it was made from, as its share's record says, and one that the sockets service refuses is
// known as refused until a later try is taken (QD-1984).
func TestProgramShareServeStatesTheHostsOrigin(t *testing.T) {
	world := newTestProgramShareWorld(t)
	genesis := sha256.Sum256([]byte("synthetic island"))
	islandHost, err := ProgramCommunityShareHost(world.memberId, StorageStoreRef{Mode: StorageModeIsland, GenesisSha256: genesis[:]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	archive := testProgramShareServeArchive(t, "")
	world.source.add(world.host, archive, "", false, 1)
	world.source.add(islandHost, archive, "", false, 2)
	func() {
		world.source.stateLock.Lock()
		defer world.source.stateLock.Unlock()
		world.source.memberId = world.memberId
		world.source.shares[1].Body.StoreGenesis = genesis[:]
	}()
	setRefusal := func(refusal error) {
		world.publisher.stateLock.Lock()
		defer world.publisher.stateLock.Unlock()
		world.publisher.refusal = refusal
	}
	setRefusal(&SocketCodeError{Err: ErrSocketDenied})
	world.server.pass(t.Context())
	if len(world.publisher.origins) != 2 || !world.server.hostRefused(world.host) || !world.server.hostRefused(islandHost) {
		t.Fatalf("a refused host is not known as one: %v", world.publisher.origins)
	}
	for host, storeGenesis := range map[string][]byte{world.host: nil, islandHost: genesis[:]} {
		if origin := world.publisher.origins[host]; origin.MemberId != world.memberId || !bytes.Equal(origin.StoreGenesis, storeGenesis) || !origin.made(host) {
			t.Errorf("%s registers from %+v", host, origin)
		}
	}
	setRefusal(&SocketCodeError{Err: ErrSocketUnavailable})
	world.server.pass(t.Context())
	if world.server.hostRefused(world.host) {
		t.Error("a service that did not answer is read as a refusal")
	}
}

// With no active share no host registers; a share registers its host at the next pass, a second share on it adds no
// registration, and once neither is active the host is withdrawn. A host only an unknown or malformed share names
// never registers.
func TestProgramShareServeListenerWithdrawnWhenNoneActive(t *testing.T) {
	world := newTestProgramShareWorld(t)
	world.server.pass(t.Context())
	if world.publisher.registrations.count() != 0 || len(world.server.Hosts()) != 0 {
		t.Fatal("a host registered with no active share")
	}
	archive := testProgramShareServeArchive(t, "")
	first := world.source.add(world.host, archive, "", false, 1)
	world.source.add("mta-sts", archive, "", false, 1)
	world.source.add("programs-NOT-BASE32", archive, "", false, 1)
	world.server.pass(t.Context())
	if hosts := world.server.Hosts(); !slices.Equal(hosts, []string{world.host}) || world.publisher.registrations.count() != 1 {
		t.Fatalf("serving %v after %d registrations", hosts, world.publisher.registrations.count())
	}
	second := world.source.add(world.host, archive, "", false, 2)
	world.server.pass(t.Context())
	if world.publisher.registrations.count() != 1 {
		t.Errorf("a second share on the host registered it again: %d", world.publisher.registrations.count())
	}
	world.source.revoke(first)
	world.server.pass(t.Context())
	if hosts := world.server.Hosts(); !slices.Equal(hosts, []string{world.host}) {
		t.Errorf("one share left, serving %v", hosts)
	}
	world.source.revoke(second)
	world.server.pass(t.Context())
	if hosts := world.server.Hosts(); len(hosts) != 0 {
		t.Errorf("none left, serving %v", hosts)
	}
	// a vault that does not read serves nothing, and the host registers again once it reads
	world.source.add(world.host, archive, "", false, 3)
	world.source.stateLock.Lock()
	world.source.sharesErr = ErrProgramVaultUnavailable
	world.source.stateLock.Unlock()
	world.server.pass(t.Context())
	if len(world.server.Hosts()) != 0 {
		t.Error("serving with a vault that does not read")
	}
	world.source.stateLock.Lock()
	world.source.sharesErr = nil
	world.source.stateLock.Unlock()
	world.server.pass(t.Context())
	if len(world.server.Hosts()) != 1 || world.publisher.registrations.count() != 2 {
		t.Errorf("serving %v after %d registrations", world.server.Hosts(), world.publisher.registrations.count())
	}
}

// A host whose registration the sockets service ended registers again at the next pass: its shares' links answered nobody
// until the daemon started anew.
func TestProgramShareServeRegistersAHostAgainOnceTheServiceEndedIt(t *testing.T) {
	world := newTestProgramShareWorld(t)
	world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
	world.server.pass(t.Context())
	publish, registration := world.publisher.of(world.host)
	if publish == nil || registration == nil || world.publisher.registrations.count() != 1 {
		t.Fatalf("%d registrations of a shared host", world.publisher.registrations.count())
	}
	registration.Close()
	awaitTestState(t, "the front of the ended registration", publish.isClosed)
	world.server.pass(t.Context())
	again, _ := world.publisher.of(world.host)
	if world.publisher.registrations.count() != 2 || again == publish || again.isClosed() {
		t.Fatalf("%d registrations once the service ended the first", world.publisher.registrations.count())
	}
	if hosts := world.server.Hosts(); !slices.Equal(hosts, []string{world.host}) {
		t.Errorf("serving %v", hosts)
	}
	world.server.pass(t.Context())
	if count := world.publisher.registrations.count(); count != 2 {
		t.Errorf("a registration that stands was made again: %d", count)
	}
}

// programs.share (§29.12): under team the graph and file take members, a members session passing and an account's not;
// under anyone too for a share that asked the members alone; under off, or a policy not read, every request answers 404 at once and the next pass withdraws the host.
func TestProgramShareServeTeamModeTakesMembers(t *testing.T) {
	for _, mode := range []protocol.ProgramsShareMode{protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE} {
		world := newTestProgramShareWorld(t)
		world.source.setMode(mode)
		id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
		world.server.pass(t.Context())
		publish, _ := world.publisher.of(world.host)
		grant := publish.front.policy.PublishGrant("tls/443/"+world.host, world.host, world.fixture.clock.Now())
		if grant == nil || grant.Audience != protocol.AclAudience_ACL_AUDIENCE_MEMBERS || !grant.OpenRoutes ||
			grant.AppMode != protocol.AclAppMode_ACL_APP_MODE_HTTP || len(grant.GrantIds) != 0 || !grant.Expires.IsZero() {
			t.Fatalf("%s: the host's grant %+v", mode, grant)
		}
		client := world.client(world.host)
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", world.memberSession(world.host), true)); response.StatusCode != http.StatusOK {
			t.Errorf("%s: a member: %d", mode, response.StatusCode)
		}
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", world.accountSession(world.host), false)); response.StatusCode == http.StatusOK {
			t.Errorf("%s: an account of another network reached the graph", mode)
		}
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true)); response.StatusCode != http.StatusOK {
			t.Errorf("%s: the public page: %d", mode, response.StatusCode)
		}
	}

	world := newTestProgramShareWorld(t)
	id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	session := world.memberSession(world.host)
	world.source.setMode(protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF)
	for _, path := range []string{"/" + id, "/" + id + "/graph"} {
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, session, true)); response.StatusCode != http.StatusNotFound {
			t.Errorf("%s under off: %d", path, response.StatusCode)
		}
	}
	world.server.pass(t.Context())
	if len(world.server.Hosts()) != 0 {
		t.Error("serving under off")
	}
	world.source.stateLock.Lock()
	world.source.mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	world.source.modeErr = ErrComputePolicyUnread
	world.source.stateLock.Unlock()
	world.server.pass(t.Context())
	if len(world.server.Hosts()) != 0 {
		t.Error("serving under a policy not read")
	}
}

// Two shares of one member's host, one for any URnetwork account and one for the members: each share's own paths ask the
// issuer for its audience, an account of another network reads the first and never the second, and a member reads both
// with one session. programs.share narrows both at once, and gives the first back when it allows any account again.
func TestProgramShareServeEachShareHasItsAudience(t *testing.T) {
	world := newTestProgramShareWorld(t)
	archive := testProgramShareServeArchive(t, "")
	wide := world.source.add(world.host, archive, "", false, 1)
	members := world.source.add(world.host, archive, "", false, 2)
	world.source.setAudience(wide, ProgramShareAudienceAnyone)
	world.server.pass(t.Context())
	publish, _ := world.publisher.of(world.host)
	if grant := publish.front.policy.PublishGrant("tls/443/"+world.host, world.host, world.fixture.clock.Now()); grant == nil ||
		grant.Audience != protocol.AclAudience_ACL_AUDIENCE_MEMBERS {
		t.Fatalf("the host's own grant: %+v", grant)
	}
	client := world.client(world.host)
	status := func(path string, session string, navigation bool) (int, string) {
		response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, session, navigation))
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, location.Query().Get(tlsEdgeLoginAudienceParameter)
	}
	memberSession, accountSession := world.memberSession(world.host), world.accountSession(world.host)
	requireStatuses := func(label string, wideAudience string, accountStatus int) {
		t.Helper()
		for _, path := range []string{"/graph", "/program.agentx"} {
			for _, id := range []string{wide, members} {
				want := tlsEdgeLoginAudienceMembers
				if id == wide {
					want = wideAudience
				}
				if code, asked := status("/"+id+path, "", true); code != http.StatusFound || asked != want {
					t.Errorf("%s: %s with no session: %d asking %q, want %q", label, path, code, asked, want)
				}
				if code, _ := status("/"+id+path, memberSession, true); code != http.StatusOK {
					t.Errorf("%s: %s for a member: %d", label, path, code)
				}
			}
			if code, _ := status("/"+wide+path, accountSession, false); code != accountStatus {
				t.Errorf("%s: %s of the wide share for an account: %d, want %d", label, path, code, accountStatus)
			}
			if code, _ := status("/"+members+path, accountSession, false); code != http.StatusUnauthorized {
				t.Errorf("%s: %s of the members' share for an account: %d", label, path, code)
			}
			// an account reads the members' share only by signing in as one of them
			if code, asked := status("/"+members+path, accountSession, true); code != http.StatusFound || asked != tlsEdgeLoginAudienceMembers {
				t.Errorf("%s: %s of the members' share, opened by an account: %d asking %q", label, path, code, asked)
			}
		}
	}
	requireStatuses("under anyone", tlsEdgeLoginAudienceAccounts, http.StatusOK)

	// an Owner turns the setting to team: refused at the next request, and after the pass the page asks for members
	world.source.setMode(protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM)
	if code, _ := status("/"+wide+"/graph", accountSession, true); code != http.StatusNotFound {
		t.Errorf("an account at the first request under team: %d", code)
	}
	if code, _ := status("/"+wide+"/graph", memberSession, true); code != http.StatusOK {
		t.Errorf("a member at the first request under team: %d", code)
	}
	world.server.pass(t.Context())
	requireStatuses("under team", tlsEdgeLoginAudienceMembers, http.StatusUnauthorized)

	// and back: links shared with any URnetwork account work again
	world.source.setMode(protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE)
	world.server.pass(t.Context())
	requireStatuses("under anyone again", tlsEdgeLoginAudienceAccounts, http.StatusOK)

	// a member the config no longer holds is no member, whatever its session says
	world.config.stateLock.Lock()
	clear(world.config.members)
	world.config.stateLock.Unlock()
	for _, id := range []string{wide, members} {
		if code, _ := status("/"+id+"/graph", memberSession, false); code != http.StatusUnauthorized {
			t.Errorf("a removed member's session: %d", code)
		}
	}
}

// Narrowing holds at the next request, before any pass, also for a page that is open: an account gets nothing more and a
// member goes on. The request asks for a pass, after which the front signs members in alone.
func TestProgramShareServeNarrowsAtTheNextRequest(t *testing.T) {
	world := newTestProgramShareWorld(t)
	id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
	world.source.setAudience(id, ProgramShareAudienceAnyone)
	world.server.pass(t.Context())
	client := world.client(world.host)
	memberSession, accountSession := world.memberSession(world.host), world.accountSession(world.host)
	if response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true)); response.StatusCode != http.StatusOK || strings.Contains(body, "Members only") {
		t.Fatalf("the public page of a share with any account: %d %q", response.StatusCode, body)
	}
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", accountSession, true)); response.StatusCode != http.StatusOK {
		t.Fatalf("an account before the narrowing: %d", response.StatusCode)
	}
	if len(world.server.refreshes) != 0 {
		t.Fatal("a pass asked for with nothing changed")
	}
	world.source.setAudience(id, ProgramShareAudienceTeam)
	for _, path := range []string{"/" + id + "/graph", "/" + id + "/program.agentx"} {
		if response, body := tlsFrontTestDo(t, client, world.request(world.host, path, accountSession, true)); response.StatusCode != http.StatusNotFound || strings.Contains(body, "entry") {
			t.Errorf("%s for an account after the narrowing: %d", path, response.StatusCode)
		}
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, memberSession, true)); response.StatusCode != http.StatusOK {
			t.Errorf("%s for a member after the narrowing: %d", path, response.StatusCode)
		}
	}
	if response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true)); response.StatusCode != http.StatusOK || !strings.Contains(body, "Members only") {
		t.Errorf("the public page after the narrowing: %d %q", response.StatusCode, body)
	}
	if len(world.server.refreshes) != 1 {
		t.Error("the narrowing did not ask for a pass")
	}
	world.server.pass(t.Context())
	response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", accountSession, true))
	if location, err := url.Parse(response.Header.Get("Location")); err != nil || response.StatusCode != http.StatusFound ||
		location.Query().Get(tlsEdgeLoginAudienceParameter) != tlsEdgeLoginAudienceMembers {
		t.Errorf("an account after the pass: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
}

// A download under way stops at its next piece once the share is narrowed or revoked: an account gets the pieces sent
// before it and no whole file, while a member's goes on through a narrowing.
func TestProgramShareServeStopsADownloadAtTheNextPiece(t *testing.T) {
	const pieces = 4
	archive := testProgramShareServeArchive(t, "")
	for _, test := range []struct {
		label  string
		member bool
		change func(source *testProgramShareSource, id string)
		whole  bool
	}{
		{label: "an account, narrowed", member: false, change: func(source *testProgramShareSource, id string) { source.setAudience(id, ProgramShareAudienceTeam) }, whole: false},
		{label: "a member, narrowed", member: true, change: func(source *testProgramShareSource, id string) { source.setAudience(id, ProgramShareAudienceTeam) }, whole: true},
		{label: "a member, revoked", member: true, change: func(source *testProgramShareSource, id string) { source.revoke(id) }, whole: false},
		{label: "an account, turned to team", member: false, change: func(source *testProgramShareSource, id string) {
			source.setMode(protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM)
		}, whole: false},
	} {
		world := newTestProgramShareWorld(t)
		id := world.source.add(world.host, archive, "", false, 1)
		world.source.setAudience(id, ProgramShareAudienceAnyone)
		world.server.pass(t.Context())
		session := world.accountSession(world.host)
		if test.member {
			session = world.memberSession(world.host)
		}
		sent := []int{}
		world.source.setPieces(pieces, func(index int) {
			sent = append(sent, index)
			if index == 1 {
				test.change(world.source, id)
			}
		})
		response, err := world.client(world.host).Do(world.request(world.host, "/"+id+"/program.agentx?download=1", session, true))
		if err != nil {
			t.Fatalf("%s: %v", test.label, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", test.label, response.StatusCode)
		}
		if test.whole {
			if err != nil || !bytes.Equal(body, archive) || len(sent) != pieces {
				t.Errorf("%s: %d of %d bytes in %d pieces: %v", test.label, len(body), len(archive), len(sent), err)
			}
			continue
		}
		if err == nil || !slices.Equal(sent, []int{0, 1}) || len(archive)*2/pieces < len(body) {
			t.Errorf("%s: %d of %d bytes, pieces %v: %v", test.label, len(body), len(archive), sent, err)
		}
	}
}

// A sign-in at a share's path ends in a session only where the issuer's signed token was made for the audience the share
// takes when the visitor comes back: a token of the other audience, or of none, signs no one in, whatever was asked for
// or when, and a share narrowed while the visitor signs in takes no other network's account.
func TestProgramShareServeSignInHoldsTheTokensAudience(t *testing.T) {
	for _, test := range []struct {
		label string
		// the share asked for, and whether it is narrowed before the visitor comes back
		wide     bool
		narrowed bool
		// what the token says: its audience, nil for none, and whether it names a member of this network
		audience any
		member   bool
		signedIn bool
	}{
		{label: "any account, a token for accounts", wide: true, audience: "accounts", signedIn: true},
		{label: "any account, a token for members", wide: true, audience: "members", member: true},
		{label: "any account, a token for none", wide: true},
		{label: "any account, narrowed meanwhile", wide: true, narrowed: true, audience: "accounts"},
		{label: "any account, narrowed meanwhile, a member's token for accounts", wide: true, narrowed: true, audience: "accounts", member: true},
		{label: "members, a member's token for members", audience: "members", member: true, signedIn: true},
		{label: "members, another account's token for accounts", audience: "accounts"},
		{label: "members, another account's token for members", audience: "members"},
		{label: "members, a member's token for accounts", audience: "accounts", member: true},
		{label: "members, a member's token for none", member: true},
		{label: "members, a member's token for another word", audience: "Members", member: true},
	} {
		world := newTestProgramShareWorld(t)
		id := world.source.add(world.host, testProgramShareServeArchive(t, ""), "", false, 1)
		if test.wide {
			world.source.setAudience(id, ProgramShareAudienceAnyone)
		}
		world.server.pass(t.Context())
		publish, _ := world.publisher.of(world.host)
		issuer := newTlsEdgeTestIssuer(t, world.fixture.clock)
		publish.front.login.client = &http.Client{Transport: issuer}
		client := world.client(world.host)
		response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", "", true))
		location, err := url.Parse(response.Header.Get("Location"))
		preCookie := tlsEdgeTestCookie(response, tlsPreLoginCookieName)
		if err != nil || response.StatusCode != http.StatusFound || preCookie == nil {
			t.Fatalf("%s: the sign-in: %d to %q", test.label, response.StatusCode, response.Header.Get("Location"))
		}
		query := location.Query()
		if want := map[bool]string{true: "accounts", false: "members"}[test.wide]; query.Get("ur_audience") != want || len(query["ur_audience"]) != 1 {
			t.Errorf("%s: asked for %q", test.label, query["ur_audience"])
		}
		if test.narrowed {
			world.source.setAudience(id, ProgramShareAudienceTeam)
			world.server.pass(t.Context())
		}
		subjectId, networkId := NewId(), NewId()
		claims := map[string]any{"network_name": "visitor-network"}
		if test.member {
			networkId = world.fixture.networkId
			claims["ur_user_id"] = NewId().String()
			world.config.stateLock.Lock()
			if world.config.members == nil {
				world.config.members = map[Id]bool{}
			}
			world.config.members[subjectId] = true
			world.config.stateLock.Unlock()
		}
		if test.audience != nil {
			claims["ur_audience"] = test.audience
		}
		code := issuer.grantWith(query, subjectId, networkId, claims, nil)
		request := world.request(world.host, tlsEdgeLoginCallbackPath+"?"+url.Values{"code": {code}, "state": {query.Get("state")}}.Encode(), "", true)
		request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
		request.AddCookie(&http.Cookie{Name: preCookie.Name, Value: preCookie.Value})
		response, _ = tlsFrontTestDo(t, client, request)
		session := tlsEdgeTestCookie(response, tlsSessionCookieName)
		if !test.signedIn {
			if response.StatusCode != http.StatusForbidden || session != nil {
				t.Errorf("%s: %d with a session %t", test.label, response.StatusCode, session != nil)
			}
			continue
		}
		if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/"+id+"/graph" || session == nil {
			t.Errorf("%s: %d to %q", test.label, response.StatusCode, response.Header.Get("Location"))
			continue
		}
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", session.Value, true)); response.StatusCode != http.StatusOK {
			t.Errorf("%s: the graph signed in: %d", test.label, response.StatusCode)
		}
	}
}

// What the edge can tell of a visitor: its connection's address, times and bytes, and the account that a sign-in names.
// The TLS ends on this device, and a sign-in names the site alone (tls_edge_login.go).
const testProgramShareSees = "URnetwork carries this site encrypted and never sees this page or the program. " +
	"It does see your network address, when you connect, how much data passes and which account signs in."

// The public page says that members alone may sign in exactly where the front holds the sign-in to them.
func TestProgramSharePageSaysWhoMaySignIn(t *testing.T) {
	archive := testProgramShareServeArchive(t, "")
	preview, err := readAgentxWorkPreview(bytes.NewReader(archive), nil)
	if err != nil {
		t.Fatal(err)
	}
	share := &programShareServed{id: "share", body: testProgramShareBinding(archive)}
	for _, test := range []struct {
		audience protocol.AclAudience
		network  string
		want     string
	}{
		{audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, network: "studio", want: "Members only. The account must belong to <bdi>studio</bdi>."},
		{audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, network: "", want: "Members only. The account must belong to the network that shared this."},
		{audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, network: "studio", want: ""},
	} {
		var page strings.Builder
		if err := programSharePageTemplate.ExecuteTemplate(&page, "public", programSharePublicViewOf(share, test.audience, preview, test.network)); err != nil {
			t.Fatal(err)
		}
		if test.want == "" && strings.Contains(page.String(), "Members only") || !strings.Contains(page.String(), test.want) {
			t.Errorf("%s from %q: %s", test.audience, test.network, page.String())
		}
	}
}

// A shared import is its reference alone. Anyone with the link sees its name; a signed-in visitor sees where it comes
// from and the commit that their app will check, with no graph, steps or script, and gets the frozen reference.
func TestProgramShareServeImportShowsItsSource(t *testing.T) {
	world := newTestProgramShareWorld(t)
	commit := strings.Repeat("b", 40)
	archive, err := DefaultProgramSettings().ExportImportReference(&ProgramImportReference{
		Name: "folding", Task: "build", Fields: &protocol.ImportFields{
			Source: "https://source.example/fixtures.git", Commit: commit, TreeSha256: bytes.Repeat([]byte{0x71}, 32),
			Formats: []string{"Agent Skills"}, Harness: "codex", Model: "fixture-model", Size: "cpu-2", SetupHosts: []string{"source.example"}, Egress: "default",
			Env:  []*protocol.ImportEnv{{Name: "DISABLE_TELEMETRY", Value: "1"}, {Name: "DO_NOT_TRACK", Value: "1"}},
			Repo: "ask", On: []string{"skills/fold"}, IdleStop: 30, BudgetMonth: 20_000_000_000,
			Licences: []*protocol.ImportLicence{{Path: "skills/fold", Spdx: "MIT"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := world.source.add(world.host, archive, "Folds proteins.", false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	response, public := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true))
	if response.StatusCode != http.StatusOK || !strings.Contains(public, "<bdi>folding</bdi>") || !strings.Contains(public, "Folds proteins.") {
		t.Fatalf("/<id>: %d %s", response.StatusCode, public)
	}
	for _, refused := range []string{"<dt>Agents</dt>", "source.example", commit} {
		if strings.Contains(public, refused) {
			t.Errorf("/<id> holds %q", refused)
		}
	}
	session := world.memberSession(world.host)
	response, page := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", session, true))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("/<id>/graph: %d", response.StatusCode)
	}
	for _, want := range []string{"<bdi>https://source.example/fixtures.git</bdi>", "<code>" + commit + "</code>", testProgramShareSees,
		`href="/` + id + `/program.agentx"`} {
		if !strings.Contains(page, want) {
			t.Errorf("/<id>/graph lacks %q", want)
		}
	}
	for _, refused := range []string{"<script", "program-share-graph", "Declared steps", `href="https://`} {
		if strings.Contains(page, refused) {
			t.Errorf("/<id>/graph holds %q", refused)
		}
	}
	if response, body := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/program.agentx", session, true)); response.StatusCode != http.StatusOK || body != string(archive) {
		t.Errorf("Import: %d, %d bytes", response.StatusCode, len(body))
	}
}

// The person's text is text: a name, a description and a role holding markup and a URL show escaped, never as a link
// or markup, on the public page and in the graph's data.
func TestProgramShareServeEscapesTextAndNeverLinks(t *testing.T) {
	world := newTestProgramShareWorld(t)
	description := "<script>alert(1)</script> See https://evil.example/x and <a href=\"https://evil.example/\">this</a>"
	id := world.source.add(world.host, testProgramShareServeArchiveWithRole(t, `"<b>Bold</b> https://evil.example/name"`, `"<i>Role</i>"`), description, false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	_, public := tlsFrontTestDo(t, client, world.request(world.host, "/"+id, "", true))
	_, graph := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/graph", world.memberSession(world.host), true))
	for label, body := range map[string]string{"public": public, "graph": graph} {
		for _, refused := range []string{"<script>alert", "<b>Bold", `href="https://evil`, "<a href=\"https://evil"} {
			if strings.Contains(body, refused) {
				t.Errorf("%s holds %q", label, refused)
			}
		}
		for _, want := range []string{"&lt;b&gt;Bold&lt;/b&gt;", "https://evil.example/name"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", label, want)
			}
		}
	}
	if !strings.Contains(public, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("the description is not escaped text")
	}
	if !strings.Contains(graph, `\u003ci\u003eRole`) || strings.Contains(graph, "<i>Role") || !strings.Contains(graph, "&lt;i&gt;Role&lt;/i&gt;") {
		t.Error("the role is not escaped in the graph's data and its list")
	}
}

// The frozen file is served only once its bytes are the record's: a source answering other bytes, or none, gives 404
// on the page, the graph and the file.
func TestProgramShareServeFrozenFileHashChecked(t *testing.T) {
	world := newTestProgramShareWorld(t)
	archive := testProgramShareServeArchive(t, "")
	id := world.source.add(world.host, archive, "", false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	session := world.memberSession(world.host)
	digest := sha256.Sum256(archive)
	world.source.stateLock.Lock()
	world.source.frozen[digest] = testProgramShareServeArchive(t, `"Other"`)
	world.source.stateLock.Unlock()
	for _, path := range []string{"/" + id, "/" + id + "/graph", "/" + id + "/program.agentx"} {
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, session, true)); response.StatusCode != http.StatusNotFound {
			t.Errorf("%s with other bytes: %d", path, response.StatusCode)
		}
	}
	world.source.stateLock.Lock()
	delete(world.source.frozen, digest)
	world.source.stateLock.Unlock()
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+id+"/program.agentx", session, true)); response.StatusCode != http.StatusNotFound {
		t.Errorf("with no bytes: %d", response.StatusCode)
	}
	// the reader itself errs at the end of bytes that are not the file's
	frozen := newProgramShareFrozenOf(archive)
	frozen.sha256[0] ^= 1
	if _, err := io.Copy(io.Discard, frozen.Open()); !errors.Is(err, ErrProgramShareFrozenUnavailable) {
		t.Errorf("a reader over other bytes: %v", err)
	}
}

// Each request reads the vault's shares again, so a revocation holds at the next request; the routes come from the last
// pass, so a share made since then shows its public page at once and its graph after the next pass; and past
// ShareServeMaxCount the newest shares are served.
func TestProgramShareServeReadsAtEachRequestAndBounds(t *testing.T) {
	world := newTestProgramShareWorld(t)
	world.server.settings.ShareServeMaxCount = 1
	archive := testProgramShareServeArchive(t, "")
	older := world.source.add(world.host, archive, "", false, 1)
	world.server.pass(t.Context())
	client := world.client(world.host)
	session := world.memberSession(world.host)
	reads := world.source.readCount()
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+older, "", true)); response.StatusCode != http.StatusOK {
		t.Fatalf("the share: %d", response.StatusCode)
	}
	if world.source.readCount() <= reads {
		t.Error("a request did not read the shares again")
	}
	newer := world.source.add(world.host, archive, "", false, 2)
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+newer, "", true)); response.StatusCode != http.StatusOK {
		t.Errorf("a share made since the pass, its public page: %d", response.StatusCode)
	}
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+newer+"/graph", session, true)); response.StatusCode != http.StatusNotFound {
		t.Errorf("a share made since the pass, its graph before the next: %d", response.StatusCode)
	}
	world.server.pass(t.Context())
	if response, _ := tlsFrontTestDo(t, client, world.request(world.host, "/"+newer+"/graph", session, true)); response.StatusCode != http.StatusOK {
		t.Errorf("the newest share's graph after the pass: %d", response.StatusCode)
	}
	for _, path := range []string{"/" + older, "/" + older + "/graph"} {
		if response, _ := tlsFrontTestDo(t, client, world.request(world.host, path, session, true)); response.StatusCode != http.StatusNotFound {
			t.Errorf("%s past the bound: %d", path, response.StatusCode)
		}
	}
}

// §13.9's system publish takes a share host beside mta-sts (PROG-M13-16): the front takes a handler for
// tls/443/programs-<h> and tls/443/programs-<h>.<scope>, and refuses one on another port, one whose hash is not
// lowercase base32, an empty one, two scope labels, and a share host as an ordinary endpoint.
func TestSystemPublishTargetTakesShareHostAndMtaSts(t *testing.T) {
	handler := http.NotFoundHandler()
	target := func(name string, serverName string, systemPublish bool) *TlsFrontTarget {
		target := &TlsFrontTarget{Name: name, ServerNames: []string{serverName}, AppMode: "http", SystemPublish: systemPublish}
		if systemPublish {
			target.Handler = handler
		} else {
			target.LocalAddress = "127.0.0.1:8080"
		}
		return target
	}
	for _, name := range []string{"tls/443/mta-sts", "tls/443/programs-abcdefgh", "tls/443/programs-a2b3c4d5.team"} {
		if _, err := newTlsFrontTarget(target(name, "x.example-label.sidecar.example", true)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"tls/8443/programs-abcdefgh", "tls/443/programs-abcdefg1", "tls/443/programs-short", "tls/443/programs-abcdefghi", "tls/443/programs-", "tls/443/programs-abc.a.b",
		"tls/443/programsabcdefgh", "tls/443/app"} {
		if _, err := newTlsFrontTarget(target(name, "x.example-label.sidecar.example", true)); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s as the system publish: %v", name, err)
		}
	}
	if _, err := newTlsFrontTarget(target("tls/443/programs-abcdefgh", "x.example-label.sidecar.example", false)); !errors.Is(err, errInvalidSettings) {
		t.Errorf("a share host as an ordinary endpoint: %v", err)
	}
	for name, want := range map[string]bool{
		"tls/443/programs-abcdefgh": true, "tls/443/programs-abcdefgh.team": true, "tls/443/programs-": false,
		"tls/443/programs-abcdefgh.": false, "tls/8443/programs-abcdefgh": false, "smtp/443/programs-abcdefgh": false,
		"tls/443/mta-sts": false, "tls/443/programs-ABCDEFGH": false,
	} {
		if socketProgramShareName(name) != want {
			t.Errorf("socketProgramShareName(%s) is not %t", name, want)
		}
	}
	if !socketProgramShareHostReserved("programs-anything") || socketProgramShareHostReserved("program-s") {
		t.Error("the reserved prefix")
	}
	// the composition takes the share host and mta-sts, and no other name
	fixture := newAttachedTlsCertFixture(t)
	fixture.ensureIssued()
	registrations := &testTlsListenRegistrations{edgeNetworkId: NewId()}
	component, parts := newTlsListenTestComponent(t, fixture, registrations)
	if _, err := component.serveSystemPublishAs(t.Context(), "app", handler, nil, parts); !errors.Is(err, ErrTlsListenInvalid) {
		t.Errorf("another host: %v", err)
	}
	if registrations.count() != 0 {
		t.Error("a refused host registered")
	}
	publish, err := component.serveSystemPublishAs(t.Context(), "programs-abcdefgh", handler, nil, parts)
	if err != nil {
		t.Fatal(err)
	}
	defer publish.Close()
	if registrations.addresses[0] != "tls/443/programs-abcdefgh" ||
		publish.front.target.ServerNames[0] != "programs-abcdefgh."+tlsCertTestLabel+"."+tlsCertTestRoot {
		t.Errorf("registered %v as %v", registrations.addresses, publish.front.target.ServerNames)
	}
}

// A share host's listener (PROG-M13-16; socket_admission.go's share host paragraph): its own entry registers
// tls/443/programs-<h> in app mode http with no call to §5.4's gate and no tls/ grant, only while the share server says
// it serves an active share naming the host; edges' splices are admitted on that word, which each live stream asks
// again, so once it is withdrawn PolicyChanged resets the stream and the next open is denied. The entry refuses raw,
// an expiry and a host that is no share host's, and an ordinary Listen of any programs- host is denied, the gate never
// asked.
func TestProgramShareServeListenTakesTheShareServersWord(t *testing.T) {
	fixture := newTestListenFixture(t)
	fixture.component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
		return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
	}
	fixture.generation.authorize = func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
		fixture.authorized = append(fixture.authorized, action)
		return errors.New("the test's gate refuses")
	}
	var served atomic.Bool
	share := &socketProgramShareListen{held: func(now time.Time) bool { return served.Load() }}
	host := "programs-abcdefgh"
	if _, err := fixture.component.listenProgramSharePublish(t.Context(), host, nil, share); !errors.Is(err, ErrSocketDenied) {
		t.Fatalf("with no active share: %v", err)
	}
	served.Store(true)
	for label, settings := range map[string]*SocketListenSettings{"raw": {AppMode: "raw"}, "an expiry": {Expires: time.Hour}} {
		if _, err := fixture.component.listenProgramSharePublish(t.Context(), host, settings, share); !errors.Is(err, errSocketRegistrationInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
	for _, other := range []string{"programs-ABCDEFGH", "programs-", "app", "mta-sts"} {
		if _, err := fixture.component.listenProgramSharePublish(t.Context(), other, nil, share); err == nil {
			t.Errorf("%s took the share host's entry", other)
		}
	}
	for _, address := range []string{"tls/443/" + host, "tls/443/programs-abcdefgh.team", "tls/8443/programs-abcdefgh", "tls/443/programs-anything"} {
		parsed, err := ParseSocketAddress(address)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.component.listen(t.Context(), parsed, nil, false); !errors.Is(err, ErrSocketDenied) {
			t.Errorf("an ordinary Listen of %s: %v", address, err)
		}
	}
	if len(fixture.authorized) != 0 {
		t.Fatalf("a share host went through §5.4's gate: %+v", fixture.authorized)
	}
	select {
	case page := <-fixture.service.pages:
		t.Fatalf("a refused share host registered %+v", page.Registrations)
	default:
	}

	listener, err := fixture.component.listenProgramSharePublish(t.Context(), host, nil, share)
	if err != nil {
		t.Fatalf("a served share host: %v", err)
	}
	defer listener.Close()
	page := testSocketAwait(t, fixture.service.pages, "the page")
	if registration := page.Registrations[0]; registration.Name != "tls/443/"+host || registration.Protocol != "tls" || registration.AppMode != "http" ||
		registration.GrantExpireMillis != 0 {
		t.Fatalf("the registration %+v", registration)
	}
	edgeOpen := func() (*socketPipeEnd, error) {
		ticketBytes := fixture.ticket(t, listener, func(ticket *protocol.SocketTicket) {
			ticket.DialerNetworkId = fixture.service.urnetworkEdge.Bytes()
		})
		return fixture.open(listener, &socketAdmissionRequest{ticketBytes: ticketBytes, sourceId: fixture.dialerId, edge: true})
	}
	live, err := edgeOpen()
	if err != nil {
		t.Fatalf("an edge splice of a served share host: %v", err)
	}
	served.Store(false)
	fixture.component.PolicyChanged()
	_, err = live.Read(make([]byte, 1))
	var resetErr *socketStreamResetError
	if !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED {
		t.Errorf("once the share server withdrew the host: %v", err)
	}
	if _, err := edgeOpen(); testRejectCode(err) != protocol.StreamRejectCode_SR_DENIED {
		t.Errorf("an open after the withdrawal: %v", err)
	}
}
