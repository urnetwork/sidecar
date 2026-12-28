//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// Serving program shares (DESIGN-COMPUTE §29.11, §29.12; R-PROG-6, R-PROG-7, R-PROG-10, D-PROG-8; PROG-M13-16):
// ProgramShareServer, a component of each of the member's devices that runs `ur daemon`, or a Mac's app with its Sidecar
// in it, serves the member's active shares from the vault on each share host they name, as §13.9's second system
// publish.
//
//	hosts     each pass, every ProgramSettings.ShareServeRefreshInterval and at Refresh, reads the vault's active
//	          shares (ProgramStore.CommunityShares) and programs.share at this device's pin; each host an active share
//	          names registers tls/443/<host> (serveProgramSharePublish, ListenProgramSharePublish), and a host left with
//	          none is withdrawn, as is every host under off, an unread policy or a vault that does not read. One whose
//	          registration the sockets service ended registers again at the next pass
//	grant     a host's front reads its grant from the host's own policy (programShareHostPolicy): http, members, open
//	          routes, no visitor pays and no expiry, and none once the host serves nothing; the device's config policy
//	          answers membership, identity keys and consent
//	audience  each share serves under ProgramShareAudience(programs.share, its audience), its audience the one its signed
//	          line in the vault gives (programCommunityShareLine), never the link's or the request's word. The policy
//	          answers it for the share's own paths (tlsFrontPathPolicy), members for every other, so one host holds
//	          shares of both. The page reads the record again at each request, and again at each piece of a download, and
//	          admits by whom the session names: a member's for members, any signed-in account's for accounts
//	routes    the host's built-in table (programShareRoutes): "/" public, and each served share's /<id>/graph and
//	          /<id>/program.agentx required. The policy answers it (TlsFrontRulesPolicy) rather than the front's static
//	          TlsFrontTarget.Routes, since shares come and go while the front runs
//	page      each request reads the vault's active shares and programs.share again, so a revoked share, and every
//	          share under off, answers 404 at its next request: /<id> public, the name, description, agent count, when
//	          it was shared, the network's name, whether members alone may sign in, and Sign in; /<id>/graph, the graph
//	          and the declared steps (program_share_page.go's renderer), or a shared import's source and commit; both
//	          say what URnetwork sees; /<id>/program.agentx, the frozen bytes, inline for Import or with
//	          ?download=1 as an attachment; /<id>/<asset>, the page's own style and script, which its CSP's 'self'
//	          needs; "/" and every other path 404, as an unknown share does, so the host lists nothing
//	frozen    a share's .agentx is read from the vault's session_blob pieces its body names (QD-1516), each checked
//	          as the share's piece, and served only once their size and SHA-256 are the body's; Import and Download
//	          serve those bytes, never a re-export
//	headers   every answer carries the CSP, X-Robots-Tag, Referrer-Policy, nosniff and no-store, and sets no cookie
//
// Nothing here logs a share id, a host or a name (§29.11's what servers see). The front strips the visitor's
// credentials and every cookie the handler might set; the page links nothing it shows. Safe for concurrent use.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A share's frozen file is not held whole: a piece is missing, pruned, erased or not the share's, or the pieces'
	// size or SHA-256 is not the body's. The share answers 404.
	ErrProgramShareFrozenUnavailable = errors.New("programs: a share's frozen file is not held whole")
)

// The share page's response headers (§29.11), identifiers.
const (
	programShareContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'"
	programShareRobots                = "noindex, nofollow"
	programShareReferrerPolicy        = "no-referrer"
	// The frozen file's media type, which the URnetwork app opens (§29.9).
	programShareAgentxMediaType = "application/vnd.urnetwork.agentx"
	// The frozen file's name in a Content-Disposition, fixed so no person's text reaches a header.
	programShareAgentxFileName = "program.agentx"
	// The query that asks the frozen file as a download rather than for Import.
	programShareDownloadQuery = "download"
)

// A share page's paths below /<share id>, identifiers.
const (
	programShareGraphPath  = "graph"
	programShareAgentxPath = "program.agentx"
)

// The base32 a share id is written in (QD-1514): RFC 4648 §6, lowercase, unpadded.
var programShareIdEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// A share id as its link writes it.
func programShareIdText(shareId []byte) string {
	return strings.ToLower(programShareIdEncoding.EncodeToString(shareId))
}

// One active share as the server holds it after a pass.
type programShareServed struct {
	// Its id as the link writes it.
	id   string
	body *protocol.ProgramShareBody
	// The audience its graph and file serve under now.
	audience protocol.AclAudience
}

// One host as the server holds it after a pass: what its policy answers and its page serves.
type programShareHostView struct {
	// What the host was made from, as its shares' records say.
	origin *ProgramShareHostOrigin
	routes []AclTlsRoute
	// By id.
	shares map[string]*programShareServed
	// The ids of the active shares past ProgramSettings.ShareServeMaxCount, which answer 404.
	excluded map[string]bool
}

// What the server reads of the member's shares: the Sidecar's ProgramStore and compute policy, or a test's.
type programShareSource interface {
	// The member's active shares (ProgramStore.CommunityShares).
	Shares(ctx context.Context) (*ProgramCommunityShares, error)
	// share's frozen .agentx, checked as the share's (ProgramStore.ShareFrozen).
	Frozen(ctx context.Context, share *protocol.ProgramShareBody) (*ProgramShareFrozen, error)
	// programs.share at this device's verified pin (Sidecar.ProgramsShare).
	Mode() (protocol.ProgramsShareMode, error)
}

// How the server publishes one host: the Sidecar's tls component, or a test's.
type programSharePublisher interface {
	// Serves handler as host's system publish under policy, registered on this device's word of origin while held, until the
	// closer is closed.
	Publish(ctx context.Context, host string, origin *ProgramShareHostOrigin, handler http.Handler, policy TlsFrontPolicy, held func(now time.Time) bool) (io.Closer, error)
	// The policy over this device's verified config, which each host's policy asks for membership, keys and consent.
	ConfigPolicy() TlsFrontPolicy
	// The sharing network's name as the page shows it: its alias where it has one, else its label; "" for none yet.
	NetworkName(ctx context.Context) string
}

// What newProgramShareServer takes.
type programShareServerArgs struct {
	Source    programShareSource
	Publisher programSharePublisher
	// Nil takes DefaultProgramSettings.
	Settings *ProgramSettings
	// Nil is real time.
	Clock Clock
	// Nil is the default logger.
	Log Logger
}

// The member's share server (the file header). Built by Sidecar.ServeProgramShares; Close ends it and every host.
type ProgramShareServer struct {
	ctx       context.Context
	cancel    context.CancelFunc
	source    programShareSource
	publisher programSharePublisher
	settings  *ProgramSettings
	clock     Clock
	log       Logger
	refreshes chan struct{}
	done      chan struct{}
	// One pass at a time.
	passLock sync.Mutex

	stateLock sync.Mutex
	// What the last pass read, by host.
	views map[string]*programShareHostView
	// Each host's registration, by host.
	publishes map[string]io.Closer
	// The hosts whose registration the sockets service refused at the last try.
	refused map[string]bool
	started bool
	closed  bool
}

// A server that serves nothing until its first pass: start runs its passes, a test calls pass itself.
func newProgramShareServer(ctx context.Context, args *programShareServerArgs) (*ProgramShareServer, error) {
	if args == nil || args.Source == nil || args.Publisher == nil {
		return nil, fmt.Errorf("%w: a share server needs its source and publisher", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if settings.ShareServeRefreshInterval <= 0 {
		return nil, fmt.Errorf("%w: the share server looks again after a positive interval", errInvalidSettings)
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	ctx, cancel := context.WithCancel(ctx)
	return &ProgramShareServer{
		ctx:       ctx,
		cancel:    cancel,
		source:    args.Source,
		publisher: args.Publisher,
		settings:  settings,
		clock:     clock,
		log:       log,
		refreshes: make(chan struct{}, 1),
		done:      make(chan struct{}),
		views:     map[string]*programShareHostView{},
		publishes: map[string]io.Closer{},
		refused:   map[string]bool{},
	}, nil
}

// Runs the server's passes until Close.
func (self *ProgramShareServer) start() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.started || self.closed {
		return
	}
	self.started = true
	go self.run()
}

// A pass now, then one each refresh interval or Refresh.
func (self *ProgramShareServer) run() {
	defer close(self.done)
	for {
		self.pass(self.ctx)
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.ShareServeRefreshInterval):
		case <-self.refreshes:
		}
	}
}

// Asks for a pass soon: what a device that has just made a share calls (PROG-M13-15), so its host registers without
// waiting for the interval. A revocation asks for none: each request reads the shares itself, so the revoked link
// answers 404 at once from the listener, which goes at the next interval's pass.
func (self *ProgramShareServer) Refresh() {
	select {
	case self.refreshes <- struct{}{}:
	default:
	}
}

// See SidecarComponent: the component's keychain namespace and directory.
func (self *ProgramShareServer) Name() string {
	return programShareServerComponentName
}

// See SidecarComponent: the server runs on its own context, across generations.
func (self *ProgramShareServer) Attach(env *SidecarEnv) error {
	return nil
}

// Ends the server: its passes, then every host's registration and front.
func (self *ProgramShareServer) Close() {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		return self.started
	}()
	self.cancel()
	if started {
		<-self.done
	}
	self.passLock.Lock()
	defer self.passLock.Unlock()
	publishes := func() map[string]io.Closer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publishes := self.publishes
		self.publishes = map[string]io.Closer{}
		self.views = map[string]*programShareHostView{}
		return publishes
	}()
	for _, publish := range publishes {
		publish.Close()
	}
}

// The hosts the server registers now, sorted.
func (self *ProgramShareServer) Hosts() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hosts := []string{}
	for host := range self.publishes {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	return hosts
}

// Whether the sockets service refused host's registration at the last try: it did not take this device's word for whose
// host it is (program_share_claim.go), or the network's standing does not let it.
func (self *ProgramShareServer) hostRefused(host string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused[host]
}

// One pass: reads the shares, installs what each host serves, withdraws each host left with none and registers each
// new one, and each whose registration ended. A host whose registration fails is tried again at the next pass.
func (self *ProgramShareServer) pass(ctx context.Context) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	views := self.read(ctx)
	// a host whose registration the sockets service ended is registered anew, as a new one is; passLock holds the set
	ended := func() map[string]io.Closer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.publishes)
	}()
	maps.DeleteFunc(ended, func(_ string, publish io.Closer) bool { return !systemPublishOver(publish) })
	withdrawn, added := func() ([]io.Closer, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, nil
		}
		// the views first, so a new host's registration finds its grant and routes
		self.views = views
		withdrawn := []io.Closer{}
		for host, publish := range self.publishes {
			if views[host] == nil || ended[host] != nil {
				withdrawn = append(withdrawn, publish)
				delete(self.publishes, host)
			}
		}
		added := []string{}
		for host := range views {
			if self.publishes[host] == nil {
				added = append(added, host)
			}
		}
		slices.Sort(added)
		return withdrawn, added
	}()
	for _, publish := range withdrawn {
		publish.Close()
	}
	refused := map[string]bool{}
	for _, host := range added {
		policy := &programShareHostPolicy{server: self, host: host, config: self.publisher.ConfigPolicy()}
		handler := &programShareHandler{server: self, host: host}
		held := func(now time.Time) bool {
			return self.view(host) != nil
		}
		publish, err := self.publisher.Publish(self.ctx, host, views[host].origin, handler, policy, held)
		if err != nil {
			refused[host] = errors.Is(err, ErrSocketDenied)
			if self.log.V(1).Enabled() {
				// the host is a member's, and so never logged
				self.log.Infof("[programs]a share host did not register; the next pass tries again: %T", err)
			}
			continue
		}
		kept := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed || self.views[host] == nil {
				return false
			}
			self.publishes[host] = publish
			return true
		}()
		if !kept {
			publish.Close()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused = refused
}

// What each host serves now; none where the policy, the vault or programs.share does not read, or under off, so every
// host is withdrawn.
func (self *ProgramShareServer) read(ctx context.Context) map[string]*programShareHostView {
	views := map[string]*programShareHostView{}
	mode, err := self.source.Mode()
	if err != nil {
		return views
	}
	shares, err := self.source.Shares(ctx)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[programs]the vault's shares did not read; no share host is served: %T", err)
		}
		return views
	}
	byHost := map[string][]*programShareServed{}
	for _, share := range shares.Shares {
		served, err := programShareServedOf(mode, share)
		if err != nil {
			continue
		}
		host := share.Body.GetHost()
		byHost[host] = append(byHost[host], served)
	}
	for host, served := range byHost {
		views[host] = programShareHostViewOf(served, self.settings)
		views[host].origin = &ProgramShareHostOrigin{MemberId: shares.MemberId, StoreGenesis: served[0].body.GetStoreGenesis()}
	}
	return views
}

// share as it serves under mode, or why it serves not: off, a host that is no share host's, or an id that is no
// share id's.
func programShareServedOf(mode protocol.ProgramsShareMode, share *ProgramCommunityShare) (*programShareServed, error) {
	if share == nil || len(share.Body.GetShareId()) == 0 || share.Body.GetRevokedMillis() != 0 ||
		!socketProgramShareName("tls/443/"+share.Body.GetHost()) {
		return nil, ErrProgramActionInvalid
	}
	if share.Body.GetAudience() > ProgramShareAudienceTeam {
		// an audience this build does not know may be narrower than the team's, so the share is not served
		return nil, ErrProgramShareAudienceUnknown
	}
	audience, err := ProgramShareAudience(mode, share.Audience)
	if err != nil {
		return nil, err
	}
	return &programShareServed{id: programShareIdText(share.Body.GetShareId()), body: share.Body, audience: audience}, nil
}

// One host's view of served, the newest ProgramSettings.ShareServeMaxCount by creation, ties by id.
func programShareHostViewOf(served []*programShareServed, settings *ProgramSettings) *programShareHostView {
	slices.SortFunc(served, func(a *programShareServed, b *programShareServed) int {
		if order := cmp.Compare(b.body.GetCreatedMillis(), a.body.GetCreatedMillis()); order != 0 {
			return order
		}
		return strings.Compare(a.id, b.id)
	})
	view := &programShareHostView{shares: map[string]*programShareServed{}, excluded: map[string]bool{}}
	if settings.ShareServeMaxCount < len(served) {
		kept := max(settings.ShareServeMaxCount, 0)
		for _, share := range served[kept:] {
			view.excluded[share.id] = true
		}
		served = served[:kept]
	}
	for _, share := range served {
		view.shares[share.id] = share
	}
	view.routes = programShareRoutes(view.shares)
	return view
}

// The share host's built-in route table (§29.11, owner decision 811's modes): "/" public, so an unknown path reaches
// the page, which answers 404, and each share's graph and file required. /<id> and the page's assets fall under "/".
func programShareRoutes(shares map[string]*programShareServed) []AclTlsRoute {
	routes := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModePublic}}
	ids := []string{}
	for id := range shares {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		routes = append(routes,
			AclTlsRoute{Prefix: "/" + id + "/" + programShareGraphPath, Mode: AclTlsRouteModeRequired},
			AclTlsRoute{Prefix: "/" + id + "/" + programShareAgentxPath, Mode: AclTlsRouteModeRequired},
		)
	}
	return routes
}

// What the last pass read for host, nil when it serves nothing.
func (self *ProgramShareServer) view(host string) *programShareHostView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil
	}
	view := self.views[host]
	if view == nil || len(view.shares) == 0 {
		return nil
	}
	return view
}

// One request's share on host, read again from the vault (the file header's page row): the share as it serves now, and
// whether the last pass gave it routes, nil for none, a revoked one, one under off, one past the host's bound and one
// the host does not serve. A share made since the last pass serves its public page, its routes coming at the next, and
// one whose audience changed since asks for that pass now, so the front's sign-in follows it.
func (self *ProgramShareServer) current(ctx context.Context, host string, id string) (*programShareServed, bool) {
	view := self.view(host)
	if view == nil || view.excluded[id] {
		return nil, false
	}
	held, routed := view.shares[id]
	mode, err := self.source.Mode()
	if err != nil {
		return nil, false
	}
	shares, err := self.source.Shares(ctx)
	if err != nil {
		return nil, false
	}
	for _, share := range shares.Shares {
		if share.Body.GetHost() != host || programShareIdText(share.Body.GetShareId()) != id {
			continue
		}
		served, err := programShareServedOf(mode, share)
		if err != nil {
			return nil, false
		}
		if routed && held.audience != served.audience {
			self.Refresh()
		}
		return served, routed
	}
	return nil, false
}

// A host's front's policy (the file header's grant and routes rows).
type programShareHostPolicy struct {
	server *ProgramShareServer
	host   string
	config TlsFrontPolicy
}

var _ TlsFrontPolicy = (*programShareHostPolicy)(nil)
var _ TlsFrontRulesPolicy = (*programShareHostPolicy)(nil)
var _ tlsFrontPathPolicy = (*programShareHostPolicy)(nil)

// The share host's grant while it serves a share, nil for any other name or once it serves none: members, which
// PathAudience widens for the paths of a share that says so.
func (self *programShareHostPolicy) PublishGrant(name string, host string, now time.Time) *TlsPublishGrant {
	if host != self.host || name != "tls/443/"+self.host {
		return nil
	}
	if self.server.view(self.host) == nil {
		return nil
	}
	return &TlsPublishGrant{
		Audience:    protocol.AclAudience_ACL_AUDIENCE_MEMBERS,
		AppMode:     protocol.AclAppMode_ACL_APP_MODE_HTTP,
		OpenRoutes:  true,
		VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF,
	}
}

// See tlsFrontPathPolicy: the audience of the share path is below, as the last pass read it. The page reads the record
// again and holds the visitor to what it says then.
func (self *programShareHostPolicy) PathAudience(path string) protocol.AclAudience {
	id, _, _ := programShareRequestPath(path)
	if view := self.server.view(self.host); view != nil {
		if share := view.shares[id]; share != nil {
			return share.audience
		}
	}
	return protocol.AclAudience_ACL_AUDIENCE_MEMBERS
}

// None: a share host takes no link token.
func (self *programShareHostPolicy) PublishGrantOf(signerId Id, grantId []byte, name string, host string, now time.Time) *TlsPublishGrant {
	return nil
}

// See TlsFrontPolicy: the device's config's.
func (self *programShareHostPolicy) MemberActive(memberId Id, now time.Time) bool {
	return self.config != nil && self.config.MemberActive(memberId, now)
}

// See TlsFrontPolicy: the device's config's.
func (self *programShareHostPolicy) IdentityKey(sidecarId Id) []byte {
	if self.config == nil {
		return nil
	}
	return self.config.IdentityKey(sidecarId)
}

// See TlsFrontPolicy: the device's config's.
func (self *programShareHostPolicy) DeviceConsented(sidecarId Id, memberId Id, now time.Time) bool {
	return self.config != nil && self.config.DeviceConsented(sidecarId, memberId, now)
}

// The host's built-in table (programShareRoutes), and every route required for any other name or once it serves none.
func (self *programShareHostPolicy) EndpointRules(name string) *AclTlsEndpoint {
	rules := &AclTlsEndpoint{Name: name, Routes: []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}}, Invites: []string{}}
	if name != "tls/443/"+self.host {
		return rules
	}
	if view := self.server.view(self.host); view != nil {
		rules.Routes = slices.Clone(view.routes)
	}
	return rules
}

// A share's frozen .agentx as the vault holds it: its pieces, checked as the share's (ProgramStore.ShareFrozen).
type ProgramShareFrozen struct {
	size   int64
	sha256 [sha256.Size]byte
	// Each piece's content, read again at each call, in order.
	pieces []func() ([]byte, error)
}

// The file's size in bytes.
func (self *ProgramShareFrozen) Size() int64 {
	return self.size
}

// The file's bytes, read a piece at a time; one whose bytes are not the share's errs at its end rather than ending.
func (self *ProgramShareFrozen) Open() io.Reader {
	return self.openWhile(nil)
}

// Open, ending before the first piece that held refuses: nil holds every piece.
func (self *ProgramShareFrozen) openWhile(held func() error) io.Reader {
	return &programShareFrozenReader{frozen: self, hash: sha256.New(), held: held}
}

// A frozen file over bytes held in memory: a test's.
func newProgramShareFrozenOf(content []byte) *ProgramShareFrozen {
	held := bytes.Clone(content)
	return &ProgramShareFrozen{
		size: int64(len(held)), sha256: sha256.Sum256(held),
		pieces: []func() ([]byte, error){func() ([]byte, error) { return held, nil }},
	}
}

// Open's reader.
type programShareFrozenReader struct {
	frozen *ProgramShareFrozen
	// asked before each piece; nil for none
	held    func() error
	hash    hash.Hash
	index   int
	current []byte
	read    int64
	err     error
}

// See io.Reader.
func (self *programShareFrozenReader) Read(p []byte) (int, error) {
	for len(self.current) == 0 && self.err == nil {
		if self.index == len(self.frozen.pieces) {
			if self.read != self.frozen.size || [sha256.Size]byte(self.hash.Sum(nil)) != self.frozen.sha256 {
				self.err = ErrProgramShareFrozenUnavailable
			} else {
				self.err = io.EOF
			}
			break
		}
		if self.held != nil {
			if self.err = self.held(); self.err != nil {
				break
			}
		}
		content, err := self.frozen.pieces[self.index]()
		self.index += 1
		if err != nil {
			self.err = err
			break
		}
		self.current = content
	}
	if len(self.current) == 0 {
		return 0, self.err
	}
	n := copy(p, self.current)
	self.hash.Write(self.current[:n])
	self.current = self.current[n:]
	self.read += int64(n)
	return n, nil
}

// share's frozen .agentx from the vault's session_blob pieces its body names (QD-1516): each a live kind-55 entry of
// the vault whose part_sha256 is the file's, at its index of the body's count, holding at most
// SharePieceMaxByteCount, and together exactly the body's size and SHA-256. Each piece is read once here to check the
// whole and again, one at a time, as the file is served, never all of it in memory. ErrProgramShareFrozenUnavailable
// for a file not held whole.
func (self *ProgramStore) ShareFrozen(ctx context.Context, share *protocol.ProgramShareBody, settings *ProgramSettings) (*ProgramShareFrozen, error) {
	if settings == nil {
		settings = &self.settings
	}
	pieceIds := share.GetBlobEntryIds()
	switch {
	case share == nil || len(share.GetAgentxSha256()) != sha256.Size || share.GetAgentxSize() == 0,
		settings.CompressedMaxByteCount <= 0 || uint64(settings.CompressedMaxByteCount) < share.GetAgentxSize(),
		len(pieceIds) == 0 || settings.SharePieceMaxCount < len(pieceIds):
		return nil, ErrProgramShareFrozenUnavailable
	}
	ids := make([]Id, len(pieceIds))
	seen := map[Id]bool{}
	for index, raw := range pieceIds {
		if len(raw) != len(Id{}) {
			return nil, ErrProgramShareFrozenUnavailable
		}
		ids[index] = recordIdOf(raw)
		if seen[ids[index]] {
			return nil, ErrProgramShareFrozenUnavailable
		}
		seen[ids[index]] = true
	}
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	reader := self.record.Reader()
	// class 8's bodies come apart from their headers (§24.5): fetch the pieces' where this device lacks them, and read
	// what it holds where the holder is away
	if _, err := reader.FetchBodies(ctx, vaultId, func(entry *RecordReadEntry) bool {
		return seen[entry.EntryId]
	}); err != nil && !errors.Is(err, ErrEvsHolderOffline) {
		return nil, err
	}
	digest := [sha256.Size]byte(share.GetAgentxSha256())
	count := uint32(len(ids))
	frozen := &ProgramShareFrozen{size: int64(share.GetAgentxSize()), sha256: digest}
	for index, id := range ids {
		frozen.pieces = append(frozen.pieces, func() ([]byte, error) {
			entry, ok := reader.Entry(vaultId, id)
			if !ok || entry.Kind() != RecordKindSessionBlob || entry.State != RecordEntryLive || entry.BodyInvalid {
				return nil, ErrProgramShareFrozenUnavailable
			}
			body := &protocol.SessionBlobBody{}
			if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
				return nil, ErrProgramShareFrozenUnavailable
			}
			content := body.GetContent()
			if !bytes.Equal(body.GetPartSha256(), digest[:]) || body.GetIndex() != uint32(index) || body.GetCount() != count ||
				len(content) == 0 || settings.SharePieceMaxByteCount < int64(len(content)) {
				return nil, ErrProgramShareFrozenUnavailable
			}
			return content, nil
		})
	}
	if _, err := io.Copy(io.Discard, frozen.Open()); err != nil {
		return nil, ErrProgramShareFrozenUnavailable
	}
	if err := self.checkReadVault(ctx, vaultId); err != nil {
		return nil, err
	}
	return frozen, nil
}

// One host's page (the file header's page and headers rows).
type programShareHandler struct {
	server *ProgramShareServer
	host   string
}

// See http.Handler.
func (self *programShareHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Content-Security-Policy", programShareContentSecurityPolicy)
	header.Set("X-Robots-Tag", programShareRobots)
	header.Set("Referrer-Policy", programShareReferrerPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		programShareNotFound(w)
		return
	}
	id, rest, ok := programShareRequestPath(r.URL.Path)
	if !ok {
		programShareNotFound(w)
		return
	}
	share, routed := self.server.current(r.Context(), self.host, id)
	if share == nil {
		programShareNotFound(w)
		return
	}
	switch rest {
	case "":
		self.servePublic(w, r, share)
	case programShareGraphPath:
		if !routed || !programShareVisitorAdmitted(TlsVisitorOf(r.Context()), share.audience) {
			programShareNotFound(w)
			return
		}
		self.serveGraph(w, r, share)
	case programShareAgentxPath:
		if !routed || !programShareVisitorAdmitted(TlsVisitorOf(r.Context()), share.audience) {
			programShareNotFound(w)
			return
		}
		self.serveAgentx(w, r, share)
	default:
		asset, ok := programPageAssets[rest]
		if !ok {
			programShareNotFound(w)
			return
		}
		header.Set("Content-Type", asset.mediaType)
		header.Set("Content-Length", strconv.Itoa(len(asset.content)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			io.WriteString(w, asset.content)
		}
	}
}

// A share page's path as its share id and what is below it, "" for the share itself; false for a path the host serves
// nothing at.
func programShareRequestPath(path string) (id string, rest string, ok bool) {
	id, rest, below := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if id == "" || below && rest == "" || strings.Contains(rest, "/") {
		return "", "", false
	}
	return id, rest, true
}

// Whether the graph and the file open for visitor, whom the front signed in on a required route, under audience as the
// record says it now: members for a session that names a member, whom the front held to this network's config at this
// request, accounts for any signed-in visitor. The audience the front passed the visitor under is the last pass's and
// is not asked.
func programShareVisitorAdmitted(visitor *TlsVisitor, audience protocol.AclAudience) bool {
	if visitor == nil || visitor.Route != AclTlsRouteModeRequired {
		return false
	}
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
		return visitor.MemberId != (Id{})
	case protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS:
		return true
	}
	return false
}

// The one answer for an unknown, revoked or unserved share and any path the host does not serve, so it lists nothing.
func programShareNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "Not found\n")
}

// The share's frozen file read and bound to its record, or a 404 written: nil then.
func (self *programShareHandler) frozen(w http.ResponseWriter, r *http.Request, share *programShareServed) *ProgramShareFrozen {
	frozen, err := self.server.source.Frozen(r.Context(), share.body)
	// the file its reader checks its bytes against must be the one the record names
	if err != nil || frozen == nil || frozen.size != int64(share.body.GetAgentxSize()) ||
		!bytes.Equal(frozen.sha256[:], share.body.GetAgentxSha256()) {
		programShareNotFound(w)
		return nil
	}
	return frozen
}

// /<id>: the page anyone with the link sees.
func (self *programShareHandler) servePublic(w http.ResponseWriter, r *http.Request, share *programShareServed) {
	frozen := self.frozen(w, r, share)
	if frozen == nil {
		return
	}
	preview, err := readProgramShareFrozenPreview(share.body, frozen.Open(), self.server.settings)
	if err != nil {
		programShareNotFound(w)
		return
	}
	var page bytes.Buffer
	view := programSharePublicViewOf(share, share.audience, preview, self.server.publisher.NetworkName(r.Context()))
	if err := programSharePageTemplate.ExecuteTemplate(&page, "public", view); err != nil {
		programShareNotFound(w)
		return
	}
	programShareWritePage(w, r, page.Bytes())
}

// /<id>/graph: the signed-in page, its graph and declared steps.
func (self *programShareHandler) serveGraph(w http.ResponseWriter, r *http.Request, share *programShareServed) {
	frozen := self.frozen(w, r, share)
	if frozen == nil {
		return
	}
	preview, err := readProgramShareFrozenPreview(share.body, frozen.Open(), self.server.settings)
	if err != nil {
		programShareNotFound(w)
		return
	}
	var page bytes.Buffer
	view, err := programShareGraphViewOf(share, share.audience, preview, self.server.publisher.NetworkName(r.Context()), self.server.settings)
	if err == nil {
		err = programSharePageTemplate.ExecuteTemplate(&page, "graph", view)
	}
	if err != nil {
		programShareNotFound(w)
		return
	}
	programShareWritePage(w, r, page.Bytes())
}

// A rendered page, whole, as text/html.
func programShareWritePage(w http.ResponseWriter, r *http.Request, page []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write(page)
	}
}

// /<id>/program.agentx: the frozen bytes, inline for Import or, with ?download, as an attachment.
func (self *programShareHandler) serveAgentx(w http.ResponseWriter, r *http.Request, share *programShareServed) {
	frozen := self.frozen(w, r, share)
	if frozen == nil {
		return
	}
	disposition := "inline"
	if r.URL.Query().Has(programShareDownloadQuery) {
		disposition = "attachment"
	}
	header := w.Header()
	header.Set("Content-Type", programShareAgentxMediaType)
	header.Set("Content-Disposition", disposition+`; filename="`+programShareAgentxFileName+`"`)
	header.Set("Content-Length", strconv.FormatInt(frozen.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodGet {
		return
	}
	// pieces that changed under the check end the answer short of its length, never another file whole, and so does a
	// share revoked, turned off or narrowed past this visitor while they are sent
	visitor := TlsVisitorOf(r.Context())
	io.Copy(w, frozen.openWhile(func() error {
		current, _ := self.server.current(r.Context(), self.host, share.id)
		if current == nil || !programShareVisitorAdmitted(visitor, current.audience) {
			return ErrProgramShareFrozenUnavailable
		}
		return nil
	}))
}

// The vault of the admitted agents' daemon's one incarnation (programEnclaveBinding), checked at each lookup.
type programShareIncarnation interface {
	store() (*ProgramStore, error)
}

// What a ProgramShareServer over this Sidecar reads.
type programShareSidecarSource struct {
	// Set only by the admitted agents' daemon. Its ordinary ProgramStore
	// remains unable to pose as a member or modify a share.
	incarnation programShareIncarnation
	sidecar     *Sidecar
	settings    *ProgramSettings
}

// Resolve the same sponsor on each lookup, including every request for
// frozen bytes. A broken binding has no fallback to another vault.
func (self *programShareSidecarSource) store() (*ProgramStore, error) {
	if self.incarnation != nil {
		return self.incarnation.store()
	}
	return self.sidecar.ProgramStore()
}

// See programShareSource.
func (self *programShareSidecarSource) Shares(ctx context.Context) (*ProgramCommunityShares, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	scope, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	current, err := store.CommunityShares(ctx)
	if err != nil {
		return nil, err
	}
	current.MemberId = scope.memberId
	// Filter the fresh projection only. Never rewrite or revoke a link
	// whose host this member's devices cannot prove.
	current.Shares = slices.DeleteFunc(current.Shares, func(share *ProgramCommunityShare) bool {
		return share == nil || !programShareHostProved(scope.memberId, share.Body.GetHost(), share.Body.GetStoreGenesis())
	})
	return current, nil
}

// See programShareSource.
func (self *programShareSidecarSource) Frozen(ctx context.Context, share *protocol.ProgramShareBody) (*ProgramShareFrozen, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	return store.ShareFrozen(ctx, share, self.settings)
}

// See programShareSource.
func (self *programShareSidecarSource) Mode() (protocol.ProgramsShareMode, error) {
	return self.sidecar.ProgramsShare()
}

// How a ProgramShareServer over this Sidecar publishes.
type programShareSidecarPublisher struct {
	sidecar *Sidecar
}

// See programSharePublisher.
func (self *programShareSidecarPublisher) Publish(ctx context.Context, host string, origin *ProgramShareHostOrigin, handler http.Handler, policy TlsFrontPolicy, held func(now time.Time) bool) (io.Closer, error) {
	return self.sidecar.serveProgramSharePublish(ctx, host, origin, handler, policy, held)
}

// See programSharePublisher.
func (self *programShareSidecarPublisher) ConfigPolicy() TlsFrontPolicy {
	return self.sidecar.tlsFrontConfigPolicy()
}

// See programSharePublisher.
func (self *programShareSidecarPublisher) NetworkName(ctx context.Context) string {
	component := self.sidecar.tlsComponent()
	if component == nil || component.names == nil {
		return ""
	}
	names, err := component.names(ctx)
	if err != nil || names == nil {
		return ""
	}
	if len(names.Aliases) != 0 && names.Aliases[0] != "" {
		return names.Aliases[0]
	}
	return names.Label
}

// Starts this device's share server (the file header) as a component of the Sidecar, which ends it at its close:
// what `ur daemon` composes on its desktop and server legs (cli's daemon_program_shares.go) and a Mac's app while it runs,
// never a phone or ur.io's page, which serve no share (§29.10, §29.11).
func (self *Sidecar) ServeProgramShares(ctx context.Context) (*ProgramShareServer, error) {
	return self.serveProgramShares(ctx, nil)
}

// The daemon determines the role. There is no member or runner selector
// in a share request.
func (self *Sidecar) serveProgramShares(ctx context.Context, incarnation programShareIncarnation) (*ProgramShareServer, error) {
	server, err := newProgramShareServer(ctx, &programShareServerArgs{
		Source:    &programShareSidecarSource{sidecar: self, settings: self.settings.Program, incarnation: incarnation},
		Publisher: &programShareSidecarPublisher{sidecar: self},
		Settings:  self.settings.Program,
		Clock:     self.clock,
		Log:       self.log,
	})
	if err != nil {
		return nil, err
	}
	if _, err := self.AddComponent(server); err != nil {
		server.Close()
		return nil, err
	}
	server.start()
	return server, nil
}
