//go:build !js

// computetest.FakeGitHost (INTEGRATION.md §10.8 item 12; DESIGN-COMPUTE §25.4, §36.7 to §36.13, §41.7, §41.12, §43.6,
// §43.12, §43.14): the git host a person's repositories live on, for THR's, SCRUB's, TMPL's, IMP's and HIMP's tests. One
// loopback HTTPS listener (fake_https.go, its authority on P-384) serves every site over one store, each answering as its
// forge documents, never more leniently:
//
//	git_host_repo.go    the repositories, bare ones on disk that the machine's own git reads and writes, seeded by
//	                    commits, branches, tags and merged pull requests a test makes as people do
//	git_host_git.go     git's smart protocol over HTTPS, so a real git client clones, fetches and pushes, with branch
//	                    protection, token scopes and a report for each ref
//	git_host_api.go     the REST and GraphQL calls (GitHub's; Forgejo's under /api/v1): repositories, trees, contents,
//	                    branches, comparisons; git_host_api_pulls.go, those of the two parts below
//	git_host_pulls.go   pull requests, their reviews, comments and merges
//	git_host_ci.go      CI: the workflow files a pushed commit holds make runs, whose jobs a test's script decides, with
//	                    their logs, annotations and check runs, and the statuses others post; git_host_ci_shell.go, the
//	                    script that runs a job's own steps
//	git_host_public.go  what needs no account: archives by commit, on each forge's own address, and GitLab's and
//	                    Bitbucket's comparisons
//	git_host_reach.go   how a client gets here: the fake's dialer, a sidecar.ServiceEgressDialer, a CONNECT proxy and
//	                    the environment a real git client takes, and further listeners; git_host_client.go, a person's
//	                    own git, and git_host_service.go, the definition of a connection to the host
//
// A person is an account (AddAccount); a client is known by its token (AddToken, or TokenCheck, which FakeOauthIssuer's
// CheckAccessToken fills). Every request is logged with who made it and what it changed (Requests), every ref a push
// named with what came of it (Pushes). A call the fake does not serve answers 501 and is kept (Unscripted), so a test
// ends by holding that Err is nil. A fault (AddFault) refuses, drops, holds or cuts the requests it matches, and counts
// those it acted on.
//
// A test acts for a person at the host's own site through the methods that name an account (OpenPull, MergePull,
// ClosePull, Protect): they obey the same rules as the API and are no requests, so Requests holds only what a client
// sent.
//
// Every value is synthetic: .example hosts, tokens and ids drawn from the seed and the fake's counters, so one script on
// one seed and one clock makes the same commits. Nothing sleeps: a hold is a barrier the test releases, and every time
// is the injected clock's. No webhook and no merge queue: no specification names one.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	// A call the fake was not scripted for: an endpoint it does not serve, or a CI job no script decides.
	ErrFakeGitUnscripted = errors.New("computetest: the git host was not scripted for this call")
	// What the host refused, as a *FakeGitRefusal says.
	ErrFakeGitRefused = errors.New("computetest: the git host refused")
	// Arguments no host takes, or a name the fake does not hold.
	ErrFakeGitArgs = errors.New("computetest: the git host's arguments")
	// The machine's git failed.
	ErrFakeGitProgram = errors.New("computetest: git")
)

// Which forge a site answers as (identifiers).
type FakeGitDialect string

const (
	// GitHub: an API host and an archive host of their own.
	FakeGitGithub FakeGitDialect = "github"
	// Forgejo and Gitea: everything on one host, the API under /api/v1. What a host of no known name is read as.
	FakeGitForgejo FakeGitDialect = "forgejo"
	// GitLab and Bitbucket: git, archives and comparisons alone.
	FakeGitGitlab    FakeGitDialect = "gitlab"
	FakeGitBitbucket FakeGitDialect = "bitbucket"
)

// The default sites' hosts (identifiers).
const (
	FakeGitHostName       = "git.example"
	FakeGitGithubWebHost  = "github.example"
	FakeGitGithubApiHost  = "api.github.example"
	FakeGitGithubArchives = "codeload.github.example"
)

// One face of the host: the forge it answers as and the names it answers at. Every site shows the same repositories.
type FakeGitSite struct {
	Dialect FakeGitDialect
	// Pages, git and, where ArchiveHost is empty, archives.
	WebHost string
	// The API's own host; empty serves it on WebHost alone, under /api/v1 or /api/v3.
	ApiHost string
	// Archives' own host, codeload's place; empty for none.
	ArchiveHost string
}

// The fake's settings (QD-702).
type FakeGitHostSettings struct {
	// The machine's git; empty is git on PATH.
	GitPath string
	// A push's or a fetch negotiation's body, and an API call's.
	GitBodyMaxByteCount int64
	ApiBodyMaxByteCount int64
	// How much of an API call's body the log keeps.
	LoggedBodyMaxByteCount int
	// A page of a list, and the most a caller may ask for.
	PageCount    int
	PageMaxCount int
	// The commits a comparison lists.
	CompareCommitMaxCount int
	// The number the first pull request of a repository takes, so a test's #12 is #12.
	FirstPullNumber int
}

// The fake's defaults, the only place one is set.
func DefaultFakeGitHostSettings() *FakeGitHostSettings {
	return &FakeGitHostSettings{
		GitPath:                "git",
		GitBodyMaxByteCount:    256 * 1024 * 1024,
		ApiBodyMaxByteCount:    1024 * 1024,
		LoggedBodyMaxByteCount: 64 * 1024,
		PageCount:              30,
		PageMaxCount:           100,
		CompareCommitMaxCount:  250,
		FirstPullNumber:        1,
	}
}

// Whose a bearer token is and its scopes; ok false refuses it as invalid or expired. FakeOauthIssuer's CheckAccessToken
// is one, its user the account's login.
type FakeGitTokenCheck func(token string) (login string, scopes []string, ok bool)

// What NewFakeGitHost builds on.
type FakeGitHostArgs struct {
	// Nil takes DefaultFakeGitHostSettings.
	Settings *FakeGitHostSettings
	// Nil starts a fake clock at the shared default start.
	Clock sidecar.Clock
	// The seed its keys, tokens and ids are drawn from; empty takes "computetest".
	Seed string
	// Where the repositories are kept, a folder of the test's own; empty makes one that Close removes.
	Dir string
	// Nil takes DefaultFakeGitSites.
	Sites []*FakeGitSite
	// Asked for a bearer token the test did not add; nil refuses it.
	TokenCheck FakeGitTokenCheck
}

// A Forgejo-like host at git.example and a GitHub-like one at github.example with its API and archive hosts.
func DefaultFakeGitSites() []*FakeGitSite {
	return []*FakeGitSite{
		{Dialect: FakeGitForgejo, WebHost: FakeGitHostName},
		{Dialect: FakeGitGithub, WebHost: FakeGitGithubWebHost, ApiHost: FakeGitGithubApiHost, ArchiveHost: FakeGitGithubArchives},
	}
}

// One account (AddAccount).
type FakeGitAccountArgs struct {
	// The name in its repositories' paths. Required.
	Login string
	// What its commits carry; empty takes the login, and login@users.example.
	Name  string
	Email string
	// An organization signs nothing in; a bot's acts say so.
	Organization bool
	Bot          bool
	// An organization's owners, each with an owner's rights on its repositories.
	Owners []string
}

// One access token (AddToken).
type FakeGitTokenArgs struct {
	Login string
	// Empty draws a token in the shape of GitHub's personal ones, checksum included.
	Token string
	// What the log calls it: "dana's connection".
	Name string
	// Classic scopes (repo, public_repo, workflow) and fine-grained ones (contents:write, pull_requests:write,
	// checks:read, actions:read, administration:write, workflows:write) alike. Nil passes every scope check; empty
	// reads what anyone may.
	Scopes []string
	// The repositories it opens beyond what anyone may read, by full name; nil opens every one of its account's.
	Repositories []string
	// When it stops opening anything; zero never.
	ExpiresAt time.Time
}

// What the host refused, with its answer: the API's status and message, or a push's reason. Is ErrFakeGitRefused.
type FakeGitRefusal struct {
	Status  int
	Message string
	// The validation errors beside a 422's message.
	Errors []map[string]any
}

// What was refused, in the host's words.
func (self *FakeGitRefusal) Error() string {
	message := fmt.Sprintf("%v: %d %s", ErrFakeGitRefused, self.Status, self.Message)
	for _, entry := range self.Errors {
		if text, ok := entry["message"].(string); ok {
			message += ": " + text
		}
	}
	return message
}

// See ErrFakeGitRefused.
func (self *FakeGitRefusal) Unwrap() error {
	return ErrFakeGitRefused
}

func fakeGitRefuse(status int, format string, args ...any) *FakeGitRefusal {
	return &FakeGitRefusal{Status: status, Message: fmt.Sprintf(format, args...)}
}

// A 422 whose one error says why, in the shape GitHub gives a rule of its own.
func fakeGitInvalid(resource string, format string, args ...any) *FakeGitRefusal {
	return &FakeGitRefusal{Status: http.StatusUnprocessableEntity, Message: "Validation Failed", Errors: []map[string]any{
		{"resource": resource, "code": "custom", "message": fmt.Sprintf(format, args...)},
	}}
}

// One request as received, and what came of it.
type FakeGitRequest struct {
	// Its place in the log, from 0.
	Index        int
	At           time.Time
	ConnectionId uint64
	Host         string
	Method       string
	Path         string
	RawQuery     string
	Header       http.Header
	// An API call's body, cut at LoggedBodyMaxByteCount; a push's is in Pushes.
	Body string
	// What the fake took it for, "pulls.create" or "git.push"; empty where it serves no such call. "git.probe" is a git
	// client asking whether it may push or fetch before it sends more than one buffer holds.
	Operation string
	// owner/name, empty for a call on none or one the host doesn't hold.
	Repository string
	// Who its token said it was, and which token; empty for a call with none, or one refused.
	Login string
	Token string
	// The answer's status, 0 while it is served or where a fault dropped it.
	Status int
	// Whether it changed anything: a push that moved a ref, a pull request opened. A lost answer's stays true.
	Applied bool
}

// Whether the request can only read: a GET or HEAD, a fetch's negotiation or a probe.
func (self *FakeGitRequest) Reads() bool {
	return self.Method == http.MethodGet || self.Method == http.MethodHead || self.Operation == "git.fetch" || self.Operation == "git.probe"
}

// One ref a push named, or an API call moved, and what came of it.
type FakeGitPush struct {
	At         time.Time
	Repository string
	Login      string
	Token      string
	// The request it came in, by its place in Requests.
	Request int
	Ref     string
	// The commits the client said it was moving from and to; empty for a ref made or deleted.
	Old string
	New string
	// Whether it dropped commits the ref held.
	Forced bool
	// The host's reason; empty for one it took.
	Refused string
	// The commits it brought that no ref of the host held, newest first.
	Commits []string
}

type fakeGitAccount struct {
	id   int64
	args FakeGitAccountArgs
}

type fakeGitToken struct {
	args FakeGitTokenArgs
}

// Who a request speaks for: an account through one token, or a person at the host's site, whom no token bounds.
type fakeGitPrincipal struct {
	login string
	token string
	// nil passes every scope check
	scopes []string
	// nil opens all its account does
	repositories []string
}

// See the file header.
type FakeGitHost struct {
	settings   *FakeGitHostSettings
	clock      sidecar.Clock
	seed       string
	dir        string
	ownsDir    bool
	gitPath    string
	sites      []*FakeGitSite
	tokenCheck FakeGitTokenCheck
	https      *fakeHttpsServer
	reach      *fakeGitReach

	// ends the CI jobs still running
	ctx      context.Context
	cancel   context.CancelFunc
	jobGroup sync.WaitGroup
	// the requests still served
	requestGroup sync.WaitGroup

	stateLock      sync.Mutex
	closed         bool
	loginAccounts  map[string]*fakeGitAccount
	tokens         map[string]*fakeGitToken
	repositories   map[string]*fakeGitRepository
	renamed        map[string]string
	requests       []*FakeGitRequest
	pushes         []*FakeGitPush
	kept           []error
	faults         []*FakeGitFault
	ciScripts      []*fakeGitCiScript
	drawnCount     uint64
	numberedCount  int64
	operationRoute map[string]bool
}

// A host listening on loopback at once; Close ends it.
func NewFakeGitHost(args *FakeGitHostArgs) (*FakeGitHost, error) {
	if args == nil {
		args = &FakeGitHostArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeGitHostSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	seed := args.Seed
	if seed == "" {
		seed = "computetest"
	}
	sites := args.Sites
	if sites == nil {
		sites = DefaultFakeGitSites()
	}
	gitPath := settings.GitPath
	if gitPath == "" {
		gitPath = "git"
	}
	gitPath, err := exec.LookPath(gitPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeGitProgram, err)
	}
	dir, ownsDir := args.Dir, false
	if dir == "" {
		if dir, err = os.MkdirTemp("", "computetest-git-host-"); err != nil {
			return nil, err
		}
		ownsDir = true
	}
	// Git's own messages and links name the folder resolved.
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, err
	}
	authority, err := newFakeTlsAuthorityP384(seed + " git host")
	if err != nil {
		return nil, err
	}
	https, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	self := &FakeGitHost{
		settings:       settings,
		clock:          clock,
		seed:           seed,
		dir:            dir,
		ownsDir:        ownsDir,
		gitPath:        gitPath,
		tokenCheck:     args.TokenCheck,
		https:          https,
		ctx:            ctx,
		cancel:         cancel,
		loginAccounts:  map[string]*fakeGitAccount{},
		tokens:         map[string]*fakeGitToken{},
		repositories:   map[string]*fakeGitRepository{},
		renamed:        map[string]string{},
		operationRoute: map[string]bool{},
	}
	if self.reach, err = newFakeGitReach(self); err != nil {
		self.Close()
		return nil, err
	}
	hosts := map[string]bool{}
	for _, site := range sites {
		if err := self.addSite(site, hosts); err != nil {
			self.Close()
			return nil, err
		}
	}
	return self, nil
}

// Serves one site's hosts from now on.
func (self *FakeGitHost) addSite(args *FakeGitSite, hosts map[string]bool) error {
	if args == nil || args.WebHost == "" {
		return fmt.Errorf("%w: a site with no web host", ErrFakeGitArgs)
	}
	switch args.Dialect {
	case FakeGitGithub, FakeGitForgejo, FakeGitGitlab, FakeGitBitbucket:
	default:
		return fmt.Errorf("%w: a site of dialect %q", ErrFakeGitArgs, args.Dialect)
	}
	site := *args
	for _, host := range []*string{&site.WebHost, &site.ApiHost, &site.ArchiveHost} {
		*host = strings.ToLower(*host)
		if *host != "" && hosts[*host] {
			return fmt.Errorf("%w: %s is two sites'", ErrFakeGitArgs, *host)
		}
	}
	for _, host := range []string{site.WebHost, site.ApiHost, site.ArchiveHost} {
		if host != "" {
			hosts[host] = true
			self.https.handle(host, self.front(&site, host))
		}
	}
	self.sites = append(self.sites, &site)
	return nil
}

// Drops every hold, ends the CI jobs still running, stops the listeners, joins the jobs and the requests still served,
// and removes the folder it made.
func (self *FakeGitHost) Close() {
	faults, closed := func() ([]*FakeGitFault, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		closed := self.closed
		self.closed = true
		return slices.Clone(self.faults), closed
	}()
	if closed {
		return
	}
	for _, fault := range faults {
		fault.Drop()
	}
	self.cancel()
	self.jobGroup.Wait()
	if self.reach != nil {
		self.reach.close()
	}
	self.https.close()
	self.requestGroup.Wait()
	if self.ownsDir {
		os.RemoveAll(self.dir)
	}
}

// The sites served, in order.
func (self *FakeGitHost) Sites() []*FakeGitSite {
	sites := []*FakeGitSite{}
	for _, site := range self.sites {
		copied := *site
		sites = append(sites, &copied)
	}
	return sites
}

// The fake's clock.
func (self *FakeGitHost) now() time.Time {
	return self.clock.Now().UTC()
}

// The next number for an id: accounts, repositories, pull requests, runs and jobs share one count.
func (self *FakeGitHost) nextIdWithLock() int64 {
	self.numberedCount += 1
	return self.numberedCount
}

// Adds an account; its login is then taken, by any case.
func (self *FakeGitHost) AddAccount(args *FakeGitAccountArgs) error {
	if args == nil || !fakeGitNameValid(args.Login) {
		return fmt.Errorf("%w: an account's login", ErrFakeGitArgs)
	}
	copied := *args
	copied.Owners = slices.Clone(args.Owners)
	if copied.Name == "" {
		copied.Name = copied.Login
	}
	if copied.Email == "" {
		copied.Email = strings.ToLower(copied.Login) + "@users.example"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := strings.ToLower(copied.Login)
	if self.loginAccounts[key] != nil {
		return fmt.Errorf("%w: a second account %q", ErrFakeGitArgs, copied.Login)
	}
	self.loginAccounts[key] = &fakeGitAccount{id: self.nextIdWithLock(), args: copied}
	return nil
}

// The account by login, or nil.
func (self *FakeGitHost) accountWithLock(login string) *fakeGitAccount {
	return self.loginAccounts[strings.ToLower(login)]
}

// The account whose commits carry email, or nil.
func (self *FakeGitHost) accountOfEmailWithLock(email string) *fakeGitAccount {
	for _, account := range self.loginAccounts {
		if strings.EqualFold(account.args.Email, email) {
			return account
		}
	}
	return nil
}

// Registers an access token and answers it.
func (self *FakeGitHost) AddToken(args *FakeGitTokenArgs) (string, error) {
	if args == nil {
		return "", fmt.Errorf("%w: a token's account", ErrFakeGitArgs)
	}
	copied := *args
	copied.Scopes = slices.Clone(args.Scopes)
	copied.Repositories = slices.Clone(args.Repositories)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accountWithLock(copied.Login)
	if account == nil || account.args.Organization {
		return "", fmt.Errorf("%w: a token for %q, no person here", ErrFakeGitArgs, copied.Login)
	}
	copied.Login = account.args.Login
	if copied.Token == "" {
		self.drawnCount += 1
		copied.Token = fakeGitPersonalToken(fakeBytes(self.seed, fmt.Sprintf("git token %d", self.drawnCount), 30))
	}
	if copied.Name == "" {
		copied.Name = copied.Login + "'s token"
	}
	self.tokens[copied.Token] = &fakeGitToken{args: copied}
	return copied.Token, nil
}

// Refuses token from now on, as one revoked.
func (self *FakeGitHost) RevokeToken(token string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.tokens, token)
}

// GitHub's personal token: ghp_, 30 characters of base 62, and the CRC-32 of those as 6 more.
func fakeGitPersonalToken(random []byte) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	body := make([]byte, len(random))
	for i, value := range random {
		body[i] = alphabet[int(value)%len(alphabet)]
	}
	checksum := make([]byte, 6)
	for i, rest := len(checksum)-1, crc32.ChecksumIEEE(body); 0 <= i; i -= 1 {
		checksum[i] = alphabet[rest%uint32(len(alphabet))]
		rest /= uint32(len(alphabet))
	}
	return "ghp_" + string(body) + string(checksum)
}

// The person a token opens the host for: nil and true for no token at all, false for one it refuses.
func (self *FakeGitHost) principalOf(token string, present bool) (*fakeGitPrincipal, bool) {
	if !present {
		return nil, true
	}
	now := self.now()
	added := func() *fakeGitToken {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tokens[token]
	}()
	if added != nil {
		if !added.args.ExpiresAt.IsZero() && !now.Before(added.args.ExpiresAt) {
			return nil, false
		}
		return &fakeGitPrincipal{login: added.args.Login, token: added.args.Name, scopes: added.args.Scopes, repositories: added.args.Repositories}, true
	}
	if self.tokenCheck == nil || token == "" {
		return nil, false
	}
	login, scopes, ok := self.tokenCheck(token)
	if !ok {
		return nil, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accountWithLock(login)
	if account == nil || account.args.Organization {
		return nil, false
	}
	return &fakeGitPrincipal{login: account.args.Login, token: account.args.Login + "'s connection", scopes: scopes}, true
}

// A person's own act at the host's site.
func (self *FakeGitHost) person(login string) (*fakeGitPrincipal, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accountWithLock(login)
	if account == nil || account.args.Organization {
		return nil, fmt.Errorf("%w: no person %q here", ErrFakeGitArgs, login)
	}
	return &fakeGitPrincipal{login: account.args.Login}, nil
}

// Every request received, in order; copies, so a test's change reaches nothing here.
func (self *FakeGitHost) Requests() []*FakeGitRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := make([]*FakeGitRequest, 0, len(self.requests))
	for _, request := range self.requests {
		copied := *request
		copied.Header = request.Header.Clone()
		requests = append(requests, &copied)
	}
	return requests
}

// The requests of one operation, in order.
func (self *FakeGitHost) Calls(operation string) []*FakeGitRequest {
	return slices.DeleteFunc(self.Requests(), func(request *FakeGitRequest) bool {
		return request.Operation != operation
	})
}

// The requests that changed something, in order: none, for a preview that writes nothing.
func (self *FakeGitHost) Writes() []*FakeGitRequest {
	return slices.DeleteFunc(self.Requests(), func(request *FakeGitRequest) bool {
		return !request.Applied
	})
}

// Every ref a push named, taken or refused, in order.
func (self *FakeGitHost) Pushes() []*FakeGitPush {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pushes := make([]*FakeGitPush, 0, len(self.pushes))
	for _, push := range self.pushes {
		copied := *push
		copied.Commits = slices.Clone(push.Commits)
		pushes = append(pushes, &copied)
	}
	return pushes
}

// Every call the fake was not scripted for, each an ErrFakeGitUnscripted naming it.
func (self *FakeGitHost) Unscripted() []error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.kept), func(err error) bool {
		return !errors.Is(err, ErrFakeGitUnscripted)
	})
}

// Nil where every call was one the fake was scripted for and git did all it was asked: what a test holds at its end.
func (self *FakeGitHost) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Join(self.kept...)
}

// Keeps a call the fake was not scripted for and answers its error.
func (self *FakeGitHost) keepUnscripted(format string, args ...any) error {
	err := fmt.Errorf("%w: %s", ErrFakeGitUnscripted, fmt.Sprintf(format, args...))
	self.keep(err)
	return err
}

// Keeps a failure of the fake's own, which Err answers beside the calls it was not scripted for.
func (self *FakeGitHost) keep(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept = append(self.kept, err)
}

// A failure of the fake's own as the caller sees it, kept for Err unless it came of the caller leaving.
func (self *FakeGitHost) fail(ctx context.Context, err error) *FakeGitRefusal {
	if ctx.Err() == nil {
		self.keep(err)
	}
	return fakeGitRefuse(http.StatusInternalServerError, "%v", err)
}

// What a fault does to a request it matches (identifiers).
type FakeGitFaultKind string

const (
	// Answers Status and Message and touches nothing.
	FakeGitFaultRefuse FakeGitFaultKind = "refuse"
	// Closes the connection before the request is read into effect, so nothing changed.
	FakeGitFaultDropBefore FakeGitFaultKind = "drop_before"
	// Applies the request and closes the connection with no answer: the lost response.
	FakeGitFaultDropAfter FakeGitFaultKind = "drop_after"
	// Holds the request before it takes effect, or its answer after, until Release or Drop.
	FakeGitFaultHoldBefore FakeGitFaultKind = "hold_before"
	FakeGitFaultHoldAfter  FakeGitFaultKind = "hold_after"
	// Sends the answer's first CutByteCount body bytes, then closes the connection. An answer no longer than that goes
	// out whole and isn't counted.
	FakeGitFaultCut FakeGitFaultKind = "cut"
)

// A fault for the requests it matches (AddFault): each field left empty matches any. Safe for concurrent use.
type FakeGitFault struct {
	Kind FakeGitFaultKind
	// Which requests: the log's Operation, Method, Repository and Login, and a part of the path.
	Operation    string
	Method       string
	Repository   string
	Login        string
	PathContains string
	// Lets the first SkipCount matching requests pass, then acts on Count of them: 0 acts on one, and a negative count
	// on every one until Remove. A git client asks again by itself where a connection it kept was closed on it, so a
	// drop it must see takes a negative count.
	SkipCount int
	Count     int
	// A refusal's status, message and Retry-After.
	Status     int
	Message    string
	RetryAfter time.Duration
	// How much of a cut answer's body is sent.
	CutByteCount int64

	host *FakeGitHost
	// closed as a held request arrives; released by Release (true) or Drop (false)
	reached      chan struct{}
	released     chan struct{}
	reachedOnce  sync.Once
	releasedOnce sync.Once
	dropped      bool

	// guarded by the host's stateLock
	matchedCount int
	removed      bool
	acted        []int
}

// Arms a fault and answers it.
func (self *FakeGitHost) AddFault(args *FakeGitFault) (*FakeGitFault, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a fault", ErrFakeGitArgs)
	}
	switch args.Kind {
	case FakeGitFaultRefuse:
		if args.Status < 400 {
			return nil, fmt.Errorf("%w: a refusal of status %d", ErrFakeGitArgs, args.Status)
		}
	case FakeGitFaultDropBefore, FakeGitFaultDropAfter, FakeGitFaultHoldBefore, FakeGitFaultHoldAfter, FakeGitFaultCut:
	default:
		return nil, fmt.Errorf("%w: a fault of kind %q", ErrFakeGitArgs, args.Kind)
	}
	fault := &FakeGitFault{
		Kind:         args.Kind,
		Operation:    args.Operation,
		Method:       args.Method,
		Repository:   args.Repository,
		Login:        args.Login,
		PathContains: args.PathContains,
		SkipCount:    args.SkipCount,
		Count:        args.Count,
		Status:       args.Status,
		Message:      args.Message,
		RetryAfter:   args.RetryAfter,
		CutByteCount: args.CutByteCount,
		host:         self,
		reached:      make(chan struct{}),
		released:     make(chan struct{}),
	}
	if fault.Count == 0 {
		fault.Count = 1
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if fault.Operation != "" && !self.operationRoute[fault.Operation] {
		return nil, fmt.Errorf("%w: no operation %q", ErrFakeGitArgs, fault.Operation)
	}
	self.faults = append(self.faults, fault)
	return fault, nil
}

// How many requests it acted on.
func (self *FakeGitFault) ActedCount() int {
	return len(self.Acted())
}

// The requests it acted on, by their places in Requests.
func (self *FakeGitFault) Acted() []int {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	return slices.Clone(self.acted)
}

// Acts on nothing more. A request it holds stays held.
func (self *FakeGitFault) Remove() {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	self.removed = true
}

// Closed once a request holds at it.
func (self *FakeGitFault) Reached() <-chan struct{} {
	return self.reached
}

// The held requests go on, now or as they arrive.
func (self *FakeGitFault) Release() {
	self.releasedOnce.Do(func() {
		close(self.released)
	})
}

// The held requests' connections close with no answer, now or as they arrive.
func (self *FakeGitFault) Drop() {
	self.releasedOnce.Do(func() {
		self.dropped = true
		close(self.released)
	})
}

// Holds until Release (true), or Drop or ctx's end (false).
func (self *FakeGitFault) hold(ctx context.Context) bool {
	self.reachedOnce.Do(func() {
		close(self.reached)
	})
	select {
	case <-self.released:
		return !self.dropped
	case <-ctx.Done():
		return false
	}
}

func (self *FakeGitFault) matchesWithLock(request *FakeGitRequest) bool {
	return !self.removed &&
		(self.Operation == "" || self.Operation == request.Operation) &&
		(self.Method == "" || self.Method == request.Method) &&
		(self.Repository == "" || strings.EqualFold(self.Repository, request.Repository)) &&
		(self.Login == "" || strings.EqualFold(self.Login, request.Login)) &&
		(self.PathContains == "" || strings.Contains(request.Path, self.PathContains))
}

// The fault request takes: the first armed that matches it. It is counted here, but a cut where it is made.
func (self *FakeGitHost) takeFault(request *FakeGitRequest) *FakeGitFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, fault := range self.faults {
		if !fault.matchesWithLock(request) || 0 < fault.Count && fault.Count <= len(fault.acted) {
			continue
		}
		fault.matchedCount += 1
		if fault.matchedCount <= fault.SkipCount {
			continue
		}
		if fault.Kind != FakeGitFaultCut {
			fault.acted = append(fault.acted, request.Index)
		}
		return fault
	}
	return nil
}

// Counts a cut as it is made; false once the fault has made all it may.
func (self *FakeGitFault) cuts(request *FakeGitRequest) bool {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if self.removed || 0 < self.Count && self.Count <= len(self.acted) {
		return false
	}
	self.acted = append(self.acted, request.Index)
	return true
}

// Closes the connection with no answer, or cuts the one going out.
func fakeGitDropConnection() {
	panic(http.ErrAbortHandler)
}

// The answer as it goes out: its status logged before a byte leaves, a hold or a drop taken between the request's effect
// and its answer, and a cut body closed where the fault says.
type fakeGitWriter struct {
	http.ResponseWriter
	host        *FakeGitHost
	request     *FakeGitRequest
	ctx         context.Context
	fault       *FakeGitFault
	wroteHeader bool
	sentCount   int64
}

func (self *fakeGitWriter) WriteHeader(status int) {
	if self.wroteHeader {
		return
	}
	self.wroteHeader = true
	if self.fault != nil {
		switch self.fault.Kind {
		case FakeGitFaultDropAfter:
			fakeGitDropConnection()
		case FakeGitFaultHoldAfter:
			if !self.fault.hold(self.ctx) {
				fakeGitDropConnection()
			}
		}
	}
	func() {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		self.request.Status = status
	}()
	self.ResponseWriter.WriteHeader(status)
}

func (self *fakeGitWriter) Write(body []byte) (int, error) {
	if !self.wroteHeader {
		self.WriteHeader(http.StatusOK)
	}
	if self.fault != nil && self.fault.Kind == FakeGitFaultCut {
		if left := max(self.fault.CutByteCount-self.sentCount, 0); left < int64(len(body)) && self.fault.cuts(self.request) {
			self.ResponseWriter.Write(body[:left])
			self.Flush()
			fakeGitDropConnection()
		}
	}
	count, err := self.ResponseWriter.Write(body)
	self.sentCount += int64(count)
	return count, err
}

// Sends what is buffered, so a client sees a fetch's progress as git writes it.
func (self *fakeGitWriter) Flush() {
	if flusher, ok := self.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// One request being served.
type fakeGitCall struct {
	host    *FakeGitHost
	site    *FakeGitSite
	w       *fakeGitWriter
	r       *http.Request
	request *FakeGitRequest
	// nil for nobody
	principal *fakeGitPrincipal
	// the repository its path names, once access has found it
	repository *fakeGitRepository
}

// Marks the request as one that changed something, before its answer leaves.
func (self *fakeGitCall) applied() {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	self.request.Applied = true
}

// One host of a site: the request logged, then its route.
func (self *FakeGitHost) front(site *FakeGitSite, host string) http.Handler {
	mux := self.routes(site, host)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := &FakeGitRequest{
			At:           self.now(),
			ConnectionId: fakeConnectionId(r.Context()),
			Host:         host,
			Method:       r.Method,
			Path:         r.URL.Path,
			RawQuery:     r.URL.RawQuery,
			Header:       r.Header.Clone(),
		}
		if !func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed {
				return false
			}
			self.requestGroup.Add(1)
			request.Index = len(self.requests)
			self.requests = append(self.requests, request)
			return true
		}() {
			fakeGitDropConnection()
		}
		defer self.requestGroup.Done()
		writer := &fakeGitWriter{ResponseWriter: w, host: self, request: request, ctx: r.Context()}
		mux.ServeHTTP(writer, r.WithContext(context.WithValue(r.Context(), fakeGitRequestKey{}, request)))
		// an answer of nothing at all has a status and a fault's turn too
		writer.WriteHeader(http.StatusOK)
	})
}

type fakeGitRequestKey struct{}

// One route: the operation the log and faults call it, and its handler, taken once the caller is known and a fault has
// had its turn.
func (self *FakeGitHost) route(site *FakeGitSite, operation string, serve func(call *fakeGitCall)) http.Handler {
	self.stateLock.Lock()
	self.operationRoute[operation] = true
	self.stateLock.Unlock()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, _ := r.Context().Value(fakeGitRequestKey{}).(*FakeGitRequest)
		writer, _ := w.(*fakeGitWriter)
		if request == nil || writer == nil {
			http.Error(w, "computetest: a request the front did not log", http.StatusInternalServerError)
			return
		}
		call := &fakeGitCall{host: self, site: site, w: writer, r: r, request: request}
		token, present := fakeGitTokenOf(r)
		principal, known := self.principalOf(token, present)
		call.principal = principal
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			request.Operation = operation
			if principal != nil {
				request.Login = principal.login
				request.Token = principal.token
			}
			if repository := self.repositories[fakeGitRepositoryKey(r.PathValue("owner"), r.PathValue("repo"))]; repository != nil {
				request.Repository = repository.fullNameWithLock()
			}
		}()
		if fault := self.takeFault(request); fault != nil {
			switch fault.Kind {
			case FakeGitFaultRefuse:
				call.refuseByFault(fault)
				return
			case FakeGitFaultDropBefore:
				fakeGitDropConnection()
			case FakeGitFaultHoldBefore:
				if !fault.hold(r.Context()) {
					fakeGitDropConnection()
				}
			default:
				writer.fault = fault
			}
		}
		if !known {
			call.unauthorized()
			return
		}
		serve(call)
	})
}

// A scripted refusal in the forge's own form.
func (self *fakeGitCall) refuseByFault(fault *FakeGitFault) {
	if 0 < fault.RetryAfter {
		self.w.Header().Set("Retry-After", fmt.Sprint(int64((fault.RetryAfter+time.Second-1)/time.Second)))
	}
	message := fault.Message
	if message == "" {
		message = http.StatusText(fault.Status)
	}
	self.refuse(&FakeGitRefusal{Status: fault.Status, Message: message})
}

// The access token a request carries: a bearer or token authorization, or Basic's password, whatever its user name, as
// a git client sends one.
func fakeGitTokenOf(r *http.Request) (string, bool) {
	if _, password, ok := r.BasicAuth(); ok {
		return password, true
	}
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", false
	}
	scheme, token, _ := strings.Cut(header, " ")
	if strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "token") {
		return strings.TrimSpace(token), true
	}
	return "", true
}

// An owner's or a repository's name as a path takes it.
func fakeGitNameValid(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.HasSuffix(name, ".git") && strings.IndexFunc(name, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_' || r == '.')
	}) < 0
}

// The key a repository is kept under: names match by any case.
func fakeGitRepositoryKey(owner string, name string) string {
	return strings.ToLower(owner + "/" + strings.TrimSuffix(name, ".git"))
}

// Runs the machine's git in dir with no configuration of the host's: its own home, no system or global file, no hook,
// no prompt. env adds to it.
func (self *FakeGitHost) command(ctx context.Context, dir string, env []string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, self.gitPath, args...)
	command.Dir = dir
	command.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + self.dir,
		"TMPDIR=" + os.TempDir(),
		"LC_ALL=C",
		"TZ=UTC",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	}, env...)
	return command
}

// A name for a new object folder or file of the fake's own, unique in it.
func (self *FakeGitHost) drawName(label string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.drawnCount += 1
	name := make([]byte, 8)
	binary.BigEndian.PutUint64(name, self.drawnCount)
	return fmt.Sprintf("%s-%x", label, name)
}

// The host part of an address a client dials or names.
func fakeGitHostOf(address string) string {
	host := address
	if splitHost, _, err := net.SplitHostPort(address); err == nil {
		host = splitHost
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
