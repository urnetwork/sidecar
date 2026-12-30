//go:build !ios_extension && !sidecar_http

// A checkout's repository on its host, read through the person's own connection (DESIGN-COMPUTE §36.8's hosts, §25): the
// daemon's own read, for what a scan judges by (thread_host_scan.go) and for the open pull requests a session starts
// with. No agent calls it, and only reads leave.
//
//	which     the host and the repository the checkout's remote names, its config read as text: no git runs, and no
//	          credential of the checkout's is used
//	with      a connection of the person's whose service lists that host: each call judged by the network's policy, the
//	          connection's own switches and the service's rules, as service_call's are, and refused unless it is a read.
//	          Nobody is asked, so a service whose disclosure waits for the person is not read, and the answer is masked
//	verified  the host must hold a commit the checkout has from that remote, so a remote written into a config by
//	          anyone else reads no other repository of the person's
//	without   nil: no connection, or a repository the connection does not see; the caller goes on with what the
//	          checkout holds

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
)

const (
	// The remote-tracking refs' prefix, each remote's name after it.
	threadRemoteRefPrefix = "refs/remotes/"
	// Where Forgejo and Gitea serve their API, on the forge's own host.
	threadHostForgejoBase = "/api/v1"
)

// What a host answered other than 200.
type threadHostStatusError struct {
	Status int
}

// The status alone: an answer's words are the host's.
func (self *threadHostStatusError) Error() string {
	return fmt.Sprintf("the git host answered %d", self.Status)
}

// One remote of a checkout: where it says the repository is, and a commit the checkout has from it.
type threadRemote struct {
	name       string
	host       string
	repository string
	known      *EvsGitOid
}

// The repositories the person's connections reach from this device's checkouts, each verified once.
type threadHosts struct {
	sidecar *Sidecar

	stateLock sync.Mutex
	// the connected repository by its remote, as threadHosts.key names it
	known map[string]*threadHost
}

// One repository on a host the person connected.
type threadHost struct {
	component *ServiceComponent
	// the connection it is read with
	label string
	// its address at the host's API, and the API's own
	address string
	api     string
	// the repository as the host names it, acme/api
	Name string
	// the connection's account at the host
	Login string
	// the service it is read under, whose model rule holds for what a model is shown of it
	Definition *ServiceDefinition
	// the forge keeps check runs beside a commit's statuses, as GitHub does and Forgejo does not
	checkRuns bool
}

// A repository as its host's API answers for it.
type threadHostView struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

// An account as a host's API names it.
type threadHostAccount struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

// Knows no host yet.
func newThreadHosts(sidecar *Sidecar) *threadHosts {
	return &threadHosts{sidecar: sidecar, known: map[string]*threadHost{}}
}

// The repository folder's checkout is of, with what the host says of it now, read through a connection of the person's;
// nil for none. An error is a host that could not be asked.
func (self *threadHosts) repository(ctx context.Context, folder string, settings *ThreadScanSettings) (*threadHost, *threadHostView, error) {
	remotes, err := threadRemotes(folder, settings)
	if err != nil || len(remotes) == 0 {
		return nil, nil, err
	}
	component, err := self.sidecar.ServiceComponent()
	if err != nil {
		// a device that makes no connections
		return nil, nil, nil
	}
	store, err := component.store()
	if err != nil {
		return nil, nil, nil
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, remote := range remotes {
		for _, entry := range entries {
			host, view, err := self.connected(ctx, component, store, entry, remote)
			if err != nil {
				return nil, nil, err
			}
			if host != nil {
				return host, view, nil
			}
		}
	}
	return nil, nil, nil
}

// remote's repository through entry's connection, nil where that connection does not reach or see it.
func (self *threadHosts) connected(ctx context.Context, component *ServiceComponent, store *ConnectionStore, entry *ConnectionEntry, remote *threadRemote) (*threadHost, *threadHostView, error) {
	connection := entry.Connection
	if remote.known == nil || connectionUsable(connection) != nil || !connection.Generic {
		return nil, nil, nil
	}
	definition, err := store.Definition(connection)
	if err != nil {
		return nil, nil, nil
	}
	narrowed := definition.Narrow(connection.ApiHosts, connection.FeatureNames())
	if narrowed.DefaultApiHost == "" || !slices.Contains(narrowed.ApiHosts, remote.host) {
		return nil, nil, nil
	}
	key := strings.Join([]string{entry.RepoId.String(), remote.host, remote.repository, remote.known.String()}, "\x00")
	held := func() *threadHost {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.known[key]
	}()
	if held != nil {
		view := &threadHostView{}
		_, err := held.Get(ctx, "", nil, view)
		if threadHostRefused(err) {
			return nil, nil, nil
		}
		return held, view, err
	}
	host, view, err := self.named(ctx, component, narrowed, definition, connection.Label, remote.host, remote.repository)
	if err != nil || host == nil {
		return nil, nil, err
	}
	// the host must hold what the checkout has from it
	if held, err := host.holds(ctx, *remote.known); err != nil || !held {
		return nil, nil, err
	}
	account := &threadHostAccount{}
	if _, err := host.get(ctx, host.api+"/user", nil, account); err != nil && !threadHostRefused(err) {
		return nil, nil, err
	}
	host.Name, host.Login = view.FullName, account.Login
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.known[key] = host
	return host, view, nil
}

// The repository a connection sees at one of its hosts under a name, with what the host says of it; nil where it sees
// none. Nothing but the name says that it is the one the person means.
func (self *threadHosts) named(ctx context.Context, component *ServiceComponent, narrowed *ServiceNarrowed, definition *ServiceDefinition, label, name, repository string) (*threadHost, *threadHostView, error) {
	// an API with a host of its own is at its root; one on the forge's own host is under a version
	bases := []string{""}
	if narrowed.DefaultApiHost == name {
		bases = []string{threadHostForgejoBase, "/api/v3"}
	}
	for _, base := range bases {
		api := serviceCallScheme + narrowed.DefaultApiHost + base
		host := &threadHost{component: component, label: label, api: api, address: api + "/repos/" + repository, Definition: definition, checkRuns: base != threadHostForgejoBase}
		view := &threadHostView{}
		if _, err := host.Get(ctx, "", nil, view); err != nil || view.FullName == "" {
			if err == nil || threadHostRefused(err) {
				continue
			}
			return nil, nil, err
		}
		host.Name = view.FullName
		return host, view, nil
	}
	return nil, nil, nil
}

// Whether the host has the commit in this repository.
func (self *threadHost) holds(ctx context.Context, commit EvsGitOid) (bool, error) {
	held := struct {
		Sha string `json:"sha"`
	}{}
	_, err := self.Get(ctx, "/git/commits/"+commit.String(), nil, &held)
	if threadHostRefused(err) {
		return false, nil
	}
	return err == nil && held.Sha == commit.String(), err
}

// Whether err is the host's or the policy's answer that this connection does not see something, rather than a host out
// of reach.
func threadHostRefused(err error) bool {
	if err == nil {
		return false
	}
	var status *threadHostStatusError
	if errors.As(err, &status) {
		return status.Status < 500 && status.Status != http.StatusTooManyRequests
	}
	switch ServiceErrorCodeOf(err) {
	case "", ServiceCodeUnreachable, ServiceCodeTimeout, ServiceCodeRateLimited:
		return false
	}
	return true
}

// Reads path under the repository's own address into value; whether the list has a further page.
func (self *threadHost) Get(ctx context.Context, path string, query url.Values, value any) (bool, error) {
	return self.get(ctx, self.address+path, query, value)
}

// One read at address, judged as a service call and sent only as a read. The host is asked each time; where this device
// holds its last answer to the same read, only whether that one still stands (oauth_service_held.go).
func (self *threadHost) get(ctx context.Context, address string, query url.Values, value any) (bool, error) {
	arguments := &serviceCallArguments{connection: self.label, method: http.MethodGet, path: address, query: query.Encode()}
	judgment, err := self.component.judge(ctx, arguments)
	if err != nil {
		return false, err
	}
	if judgment.call.Class != ServiceRuleRead {
		return false, serviceRefusal(ServiceCodeRefused, nil, "a scan only reads")
	}
	if err := self.component.disclosed(ctx, judgment.definition, nil); err != nil {
		return false, err
	}
	access, err := self.component.token(ctx, judgment, arguments, nil)
	if err != nil {
		return false, err
	}
	defer access.Clear()
	key := serviceHeldKey(judgment, address, query)
	held := self.component.held.of(key)
	if held != nil {
		arguments.heldTag = held.tag
	}
	answer, mask, _, err := self.component.exchange(ctx, judgment, access, arguments)
	if err != nil {
		return false, err
	}
	defer clear(answer.body)
	switch {
	case answer.tooLarge:
		return false, serviceRefusal(ServiceCodeTooLarge, nil, "an answer past the bound")
	case answer.bodyErr != nil:
		return false, answer.bodyErr
	case held != nil && answer.status == http.StatusNotModified:
	case answer.status != http.StatusOK:
		return false, &threadHostStatusError{Status: answer.status}
	default:
		held = &serviceHeldAnswer{tag: answer.header.Get("ETag"), body: answer.body, more: strings.Contains(answer.header.Get("Link"), `rel="next"`)}
	}
	masked, err := mask.json(held.body)
	if err == nil {
		err = json.Unmarshal(masked, value)
	}
	if err != nil {
		return false, &threadHostStatusError{Status: http.StatusUnsupportedMediaType}
	}
	if answer.status == http.StatusOK {
		self.component.held.keep(key, &serviceHeldAnswer{tag: held.tag, body: bytes.Clone(masked), more: held.more})
	}
	return held.more, nil
}

// The remotes of the checkout at folder that name a repository on a host, origin first.
func threadRemotes(folder string, settings *ThreadScanSettings) ([]*threadRemote, error) {
	fileSystem, err := openThreadGitFileSystem(folder, settings)
	if err != nil {
		return nil, err
	}
	defer fileSystem.Close()
	content, err := gitReadFile(fileSystem, gitConfigName, settings.Git.ConfigByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	read, err := gitParseConfig(content)
	if err != nil {
		return nil, err
	}
	refs, err := newGitRefs(fileSystem, settings.Git).List(threadRemoteRefPrefix)
	if err != nil {
		return nil, err
	}
	remotes := []*threadRemote{}
	for name, address := range read.remoteUrls {
		host, repository := threadRemoteAddress(address)
		if host == "" {
			continue
		}
		remote := &threadRemote{name: name, host: host, repository: repository}
		for _, ref := range refs {
			if strings.HasPrefix(ref.Name, threadRemoteRefPrefix+name+"/") {
				oid := ref.Oid
				remote.known = &oid
				break
			}
		}
		remotes = append(remotes, remote)
	}
	slices.SortFunc(remotes, func(a *threadRemote, b *threadRemote) int {
		switch {
		case a.name == b.name:
			return 0
		case a.name == GitRemoteName:
			return -1
		case b.name == GitRemoteName:
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	return remotes, nil
}

// The host and the owner/name a remote's address gives, over https, ssh or git's short form of ssh; "" for a folder,
// another scheme or a path that is not an owner and a name.
func threadRemoteAddress(address string) (string, string) {
	host, name := "", ""
	if strings.Contains(address, "://") {
		parsed, err := url.Parse(address)
		if err != nil || !slices.Contains([]string{"https", "http", "ssh", "git"}, parsed.Scheme) {
			return "", ""
		}
		host, name = parsed.Hostname(), parsed.Path
	} else if before, after, found := strings.Cut(address, ":"); found && !strings.Contains(before, "/") {
		host, name = before[strings.LastIndexByte(before, '@')+1:], after
	}
	owner, repository, found := strings.Cut(strings.TrimSuffix(strings.Trim(name, "/"), ".git"), "/")
	plain := func(segment string) bool {
		return segment != "" && segment != "." && segment != ".." && strings.IndexFunc(segment, func(r rune) bool {
			return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("-_.", r))
		}) < 0
	}
	if host == "" || !found || !plain(owner) || !plain(repository) {
		return "", ""
	}
	return strings.ToLower(host), owner + "/" + repository
}
