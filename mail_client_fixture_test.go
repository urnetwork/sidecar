//go:build !sidecar_http && !ios_extension && (!js || sidecar_page)

// Mail in an enrolled test network with signed repository grants,
// a fake EVS mailbox and the production ingestor.
package sidecar

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Logger that keeps every line, safe for concurrent use.
type mailTestLogger struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *mailTestLogger) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *mailTestLogger) Info(args ...any) {
	self.add(fmt.Sprint(args...))
}

func (self *mailTestLogger) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *mailTestLogger) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *mailTestLogger) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *mailTestLogger) V(level int32) Verbose {
	return &mailTestVerbose{log: self}
}

// Every level enabled, so a guarded line is kept too.
type mailTestVerbose struct {
	log *mailTestLogger
}

func (self *mailTestVerbose) Enabled() bool {
	return true
}

func (self *mailTestVerbose) Info(args ...any) {
	self.log.add(fmt.Sprint(args...))
}

func (self *mailTestVerbose) Infof(format string, args ...any) {
	self.log.add(fmt.Sprintf(format, args...))
}

// The lines so far.
func (self *mailTestLogger) snapshot() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lines)
}

// The mail routes, as a test sets them.
type mailClientTestApi struct {
	stateLock   sync.Mutex
	enableCount int
	// what the enable answers in place of turning mail on, nil for none
	enableErr error
	status    *MailNetworkStatus
	// the header blocks reported as spam, and what the next report answers (mail_spam_choice_test.go)
	spamReports   []string
	spamReportErr error
}

func (self *mailClientTestApi) MailEnable(ctx context.Context) (*MailEnabled, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.enableCount += 1
	if self.enableErr != nil {
		return nil, self.enableErr
	}
	self.status = &MailNetworkStatus{Enabled: true}
	return &MailEnabled{EnabledTime: time.UnixMilli(testMailIngestPushMillis)}, nil
}

func (self *mailClientTestApi) MailStatus(ctx context.Context) (*MailNetworkStatus, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.status == nil {
		return &MailNetworkStatus{}, nil
	}
	copied := *self.status
	return &copied, nil
}

// Has client take the network's status as a pass that read it does.
func setTestMailNetworkEnabled(client *MailClient, enabled bool) {
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.setNetworkEnabledWithLock(enabled)
}

// The repos' parts over the worlds' stand-ins: the access log's, mailcfg's and the mailbox's.
type mailClientTestParts struct {
	world *mailClientTestWorld
}

func (self *mailClientTestParts) store(repoId Id) mailStore {
	if erase := self.world.erases[repoId]; erase != nil {
		return erase.eraseStore
	}
	if group := self.world.groups[repoId]; group != nil {
		return group.store
	}
	return self.world.ingest.store
}

func (self *mailClientTestParts) config(repoId Id, args *MailConfigArgs) (*MailConfig, error) {
	args.Authority = self.world.configAuthority
	config := newMailConfig(&mailConfigTestStore{repo: self.world.configRepo, sidecarId: self.world.device}, args)
	self.world.t.Cleanup(config.Close)
	return config, nil
}

func (self *mailClientTestParts) repos(args *MailReposArgs) *MailRepos {
	return self.world.repos.repos(self.world.device)
}

func (self *mailClientTestParts) ingestor(repoId Id, args *MailIngestArgs) (*MailIngestor, error) {
	source := self.world.ingest
	if group := self.world.groups[repoId]; group != nil {
		source = group
	}
	args.Authority = source.authority
	if erase := self.world.erases[repoId]; erase != nil {
		return newMailIngestor(repoId, source.repo, erase.eraseStore, args), nil
	}
	return newMailIngestor(repoId, source.repo, source.store, args), nil
}

// The newest push of a repo on an erase store, which keeps its pushes' times; the other stand-ins date none.
func (self *mailClientTestParts) pushTime(repoId Id) time.Time {
	if erase := self.world.erases[repoId]; erase != nil {
		return erase.eraseStore.newestPushTime()
	}
	return time.Time{}
}

// An eraser of a repo on an erase store, each made counted; the other stand-ins hold no slots an ERASE could name.
func (self *mailClientTestParts) eraser(repoId Id, args *MailEraserArgs) (*MailEraser, error) {
	erase := self.world.erases[repoId]
	if erase == nil {
		return nil, ErrMailReposAbsent
	}
	self.world.eraserCount.Add(1)
	if self.world.eraserOf != nil {
		return self.world.eraserOf(repoId, args), nil
	}
	return newMailEraser(repoId, erase.eraseStore, erase.repo, args), nil
}

// The watch of the repo's stand-in, whose wake a test calls as the hint of a change of the repo.
func (self *mailClientTestParts) watch(ctx context.Context, repoId Id, wake func()) (func(), error) {
	source := self.world.ingest
	if group := self.world.groups[repoId]; group != nil {
		source = group
	}
	return source.repo.Watch(ctx, wake)
}

// Explicit group and member stores for exercising reference reconciliation through the normal component.
func (self *mailClientTestParts) groupRefs(groupId, mailboxId Id) (*MailGroupRefs, error) {
	group := self.world.groups[groupId]
	if group == nil || mailboxId != self.world.ingest.repoId {
		return nil, ErrMailReposAbsent
	}
	return newMailGroupRefs(groupId, group.store, &mailTestRemoveStore{mailTestStore: self.world.ingest.store}, group.repo.Erasures, nil), nil
}

// A member's device with mail on its in-memory stand-ins.
type mailClientTestWorld struct {
	t      *testing.T
	repos  *mailReposTestWorld
	ingest *mailIngestTestWorld
	groups map[Id]*mailIngestTestWorld
	// the repos that stand on an erase store, and how many erasers the clients made of them
	erases      map[Id]*mailEraseTestWorld
	eraserCount atomic.Int64
	// a test's own eraser of such a repo, nil for the usual one
	eraserOf        func(repoId Id, args *MailEraserArgs) *MailEraser
	configRepo      *mailConfigTestRepo
	configAuthority *mailConfigTestAuthority
	gate            *mailConfigTestGate
	api             *mailClientTestApi
	store           SidecarStore
	log             *mailTestLogger
	member          Id
	device          Id
	client          *MailClient
}

func newMailClientTestWorld(t *testing.T) *mailClientTestWorld {
	t.Helper()
	world := &mailClientTestWorld{
		t:               t,
		repos:           newMailReposTestWorld(t),
		ingest:          newMailIngestTestWorld(t),
		configRepo:      newMailConfigTestRepo(),
		configAuthority: newMailConfigTestAuthority(),
		gate:            newMailConfigTestGate(),
		api:             &mailClientTestApi{},
		store:           newMailClientFixtureStore(t),
		log:             &mailTestLogger{},
	}
	world.member, world.device = world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.repos.rebuild()
	world.configAuthority.grant(world.device, "*")
	world.client = world.newClient()
	return world
}

// A client over the world's store, as a restart makes one.
func (self *mailClientTestWorld) newClient() *MailClient {
	self.t.Helper()
	client, err := NewMailClient(&MailClientArgs{
		NetworkId: testNetworkId,
		SidecarId: self.device,
		Store:     self.store,
		Log:       self.log,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	engine := NewAclEngine(self.device, nil, nil, nil)
	if err := engine.Install(self.repos.state(), nil); err != nil {
		self.t.Fatal(err)
	}
	client.partsOverride = &mailClientTestParts{world: self}
	client.Bind(&MailBinding{
		Engine:  engine,
		Network: testMailIngestNetwork,
		Gate:    self.gate,
		Api:     self.api,
	})
	self.t.Cleanup(client.Close)
	return client
}

// The network the ingest world's recipients are under: label acme under root.example.
func testMailIngestNetwork() NetworkLabelRow {
	return NetworkLabelRow{Root: testMailIngestRoot, NetworkId: testNetworkId, Label: "acme"}
}

// Mail on, as `ur mail enable` turns it on: the mailbox, which the ingest world's deposits then go to.
func (self *mailClientTestWorld) enable() Id {
	self.t.Helper()
	if _, err := self.client.Enable(context.Background()); err != nil {
		self.t.Fatal(err)
	}
	mailboxId, err := self.client.mailboxId()
	if err != nil {
		self.t.Fatal(err)
	}
	self.ingest.repoId = mailboxId
	self.configAuthority.own(mailboxId, self.device)
	return mailboxId
}

// Ingests what the world's deposit refs hold into the mailbox, as the component's ingestor does.
func (self *mailClientTestWorld) ingestAll(mailboxId Id) {
	self.t.Helper()
	_, parts, err := self.client.bound()
	if err != nil {
		self.t.Fatal(err)
	}
	ingestor, err := parts.ingestor(mailboxId, &MailIngestArgs{SidecarId: self.device, Root: testMailIngestRoot})
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := ingestor.Ingest(context.Background()); err != nil {
		self.t.Fatal(err)
	}
	self.client.invalidateMonth(mailboxId, MailYearMonthOf(testMailIngestReceiveMillis))
}
