//go:build !ios_extension && !sidecar_http

// What a person sees and changes of their outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): one view and
// the acts beside it, over a GitHostSetup, in one form for every caller. An app that holds the core calls them, a
// desktop app and ur have them from the daemon (git_host_daemon_methods.go), and both show the same.
//
//	text      a host or an address is taken as the person typed it, and read here alone
//	acts      each needs the person's own act (confirmed). What one takes away stands in the view before it: the
//	          repositories a key opens, and those at a host
//	refusals  a code for an app's own words, and the sentence ur prints (GitHostRefusalOf). None holds a key, a
//	          passphrase or a host's words
//
// No private half of a key is in any of it.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// A device that had a key and is the person's no more.
type GitHostFormerDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// "" where this device doesn't know its name any more.
	Name string `json:"name,omitempty"`
}

// One of the person's SSH keys.
type GitHostKeyView struct {
	KeyId Id     `json:"key_id"`
	Name  string `json:"name,omitempty"`
	// The line to add at a host, its kind and its fingerprint.
	Public      string `json:"public"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	// Whether the person brought it, so it may be in use elsewhere too.
	Brought bool  `json:"brought,omitempty"`
	SavedMs int64 `json:"saved_ms"`
	// Whether this device has its copy, which another of the person's devices gives it.
	Here bool `json:"here"`
	// The devices that had it and are the person's no more, until a new key stands in its place.
	FormerDevices []GitHostFormerDevice `json:"former_devices,omitempty"`
	// The repositories it opens, by name.
	Repositories []string `json:"repositories,omitempty"`
}

// One host.
type GitHostView struct {
	// With its port where its addresses name one.
	Host string `json:"host"`
	// Whether its keys come with the release: it's always listed, and can't be removed.
	Known bool `json:"known,omitempty"`
	// Its own page for adding a key, "" for none known.
	KeysPage string          `json:"keys_page,omitempty"`
	Pins     []GitHostKeyPin `json:"pins"`
	// When the person confirmed it, zero for a known one.
	ConfirmedMs int64 `json:"confirmed_ms,omitempty"`
	// Whether its port is one that only the device's own connection reaches, and whether the person allowed that.
	NeedsOwnConnection bool `json:"needs_own_connection,omitempty"`
	OwnConnection      bool `json:"own_connection,omitempty"`
	// The repositories on the list there, by name.
	Repositories []string `json:"repositories,omitempty"`
}

// One repository on the person's list.
type GitHostRepositoryView struct {
	// Its name, which every call and card takes, and its address.
	Repository string `json:"repository"`
	Address    string `json:"address"`
	Host       string `json:"host"`
	KeyId      Id     `json:"key_id"`
	AllowedMs  int64  `json:"allowed_ms"`
	// The person's agents on their cloud computers may use it too.
	CloudComputers bool `json:"cloud_computers,omitempty"`
}

// Everything the person set up.
type GitHostSetupView struct {
	// Why no agent can use an outside host here now, nil where it can: a team's switch, for one. The rest still shows.
	Off *GitHostRefusal `json:"off,omitempty"`
	// Whether this device can use a key and change what stands here. A device that only reads can't, nor a page of ur.io's
	// that isn't one of the person's devices.
	CanChange bool `json:"can_change"`
	// The name on the person's commits, nil until they set it, and then what a page fills in for them to change or save.
	Person    *GitPerson `json:"person,omitempty"`
	Suggested *GitPerson `json:"suggested,omitempty"`
	// Whether an agent's commit on this device was refused because they set none, so the app asks for it now.
	PersonWanted bool                     `json:"person_wanted,omitempty"`
	Keys         []*GitHostKeyView        `json:"keys"`
	Hosts        []*GitHostView           `json:"hosts"`
	Repositories []*GitHostRepositoryView `json:"repositories"`
	// How many entries this version can't read, and the keys among them, which the person can still remove.
	UnreadCount  int  `json:"unread_count,omitempty"`
	UnreadKeyIds []Id `json:"unread_key_ids,omitempty"`
}

// Where a host the person named stands.
type GitHostCheckState string

const (
	// Its keys come with the release, so it wasn't asked.
	GitHostCheckKnown GitHostCheckState = "known"
	// Nobody confirmed it yet: Shown is what to compare.
	GitHostCheckNew GitHostCheckState = "new"
	// It shows the key the person confirmed.
	GitHostCheckConfirmed GitHostCheckState = "confirmed"
	// It shows another key than the one in Pins. Nothing passes that but removing the host first.
	GitHostCheckChanged GitHostCheckState = "changed"
)

// What a host the person named shows, before anything of theirs is sent there.
type GitHostCheck struct {
	Host  string            `json:"host"`
	State GitHostCheckState `json:"state"`
	// The key it shows now, nil for a known host.
	Shown *GitHostKeyPin `json:"shown,omitempty"`
	// The keys known for it.
	Pins []GitHostKeyPin `json:"pins,omitempty"`
}

// Why something about outside git hosts was refused.
type GitHostRefusal struct {
	Code string `json:"code"`
	// One plain sentence for a terminal. An app has its own words by the code.
	Message string `json:"message"`
}

// The refusals' codes: identifiers.
const (
	GitHostCodeAddress         = "address"
	GitHostCodeAddressNotSsh   = "address_not_ssh"
	GitHostCodeCantRead        = "cant_read"
	GitHostCodeDevice          = "device"
	GitHostCodeHostChanged     = "host_changed"
	GitHostCodeHostKnown       = "host_known"
	GitHostCodeHostUnknown     = "host_unknown"
	GitHostCodeKeyNotPrivate   = "key_not_private"
	GitHostCodeKeyPassphrase   = "key_passphrase"
	GitHostCodeKeyPublic       = "key_public"
	GitHostCodeKeyWeak         = "key_weak"
	GitHostCodeMaxCount        = "max_count"
	GitHostCodeName            = "name"
	GitHostCodeNetwork         = "network"
	GitHostCodeNoKey           = "no_key"
	GitHostCodeNotEnrolled     = "not_enrolled"
	GitHostCodeNotFound        = "not_found"
	GitHostCodeOff             = "off"
	GitHostCodeOwnConnection   = "own_connection"
	GitHostCodeOwnNever        = "own_connection_never"
	GitHostCodeOwnOff          = "own_connection_off"
	GitHostCodeOwnUnneeded     = "own_connection_unneeded"
	GitHostCodePolicyUnread    = "policy_unread"
	GitHostCodeUnavailable     = "unavailable"
	GitHostCodeUnconfirmed     = "unconfirmed"
	GitHostCodeUnreachable     = "unreachable"
	GitHostCodeWhichKey        = "which_key"
	GitHostCodeWrongPassphrase = "key_wrong_passphrase"
)

// A host whose keys come with the release takes no confirmation and no removal.
var errGitHostKnown = errors.New("git: this host's keys come with the release")

// What an error is refused as.
type gitRefusal struct {
	err     error
	code    string
	message string
}

// Each refusal's code and sentence, the first that matches an error.
var gitHostRefusals = []gitRefusal{
	{err: ErrSidecarNoIdentity, code: GitHostCodeNotEnrolled, message: "This device isn't set up in the network yet."},
	{err: ErrGitHostUnconfirmed, code: GitHostCodeUnconfirmed, message: "Only you can change this, not an agent."},
	{err: ErrGitHostOff, code: GitHostCodeOff, message: "Your team has turned off git hosts outside URnetwork."},
	{err: ErrComputePolicyUnread, code: GitHostCodePolicyUnread, message: "This device hasn't read the network's settings yet. Try again in a moment."},
	{err: ErrGitHostDevice, code: GitHostCodeDevice, message: "SSH keys can be used and changed only on your own phones and computers."},
	{err: errGitHostVersionless, code: GitHostCodeNetwork, message: "This network can't keep SSH keys yet."},
	{err: ErrGitHostAddressNotSsh, code: GitHostCodeAddressNotSsh, message: "Git hosts are reached by SSH only. Write the address as git@<host>:<owner>/<name>."},
	{err: ErrGitHostAddressInvalid, code: GitHostCodeAddress, message: "That isn't a git address. Write it as git@<host>:<owner>/<name>."},
	{err: ErrGitHostKeyChanged, code: GitHostCodeHostChanged, message: "This host shows another key than the one you confirmed. Ask who runs it before you remove the old one."},
	{err: errGitHostKnown, code: GitHostCodeHostKnown, message: "This host's keys come with URnetwork, so there is nothing to confirm or remove."},
	{err: ErrGitHostKeyUnknown, code: GitHostCodeHostUnknown, message: "Confirm this host's key first."},
	{err: ErrGitHostOwnOff, code: GitHostCodeOwnOff, message: "Your team sends git through its own exit, which can't reach this host's port."},
	{err: ErrGitHostOwnNever, code: GitHostCodeOwnNever, message: "A browser can't reach this host's port. An app on a phone or a computer can."},
	{err: ErrGitHostOwnUnneeded, code: GitHostCodeOwnUnneeded, message: "This host's port is reached without the device's own connection."},
	{err: ErrGitHostPort, code: GitHostCodeOwnConnection, message: "This host's port can be reached only by this device's own connection, which you have to allow for it."},
	{err: ErrGitHostUnreachable, code: GitHostCodeUnreachable, message: "The host can't be reached."},
	{err: ErrGitHostNoKey, code: GitHostCodeNoKey, message: "There is no SSH key yet."},
	{err: ErrGitHostWhichKey, code: GitHostCodeWhichKey, message: "You have several SSH keys. Choose which one opens this repository."},
	{err: ErrGitHostNotFound, code: GitHostCodeNotFound, message: "There is nothing by that name."},
	{err: ErrGitHostMaxCount, code: GitHostCodeMaxCount, message: "There is no room for another one. Remove one first."},
	{err: ErrGitHostPersonInvalid, code: GitHostCodeName, message: "Write a name and an email address, each on one line."},
	{err: ErrGitHostKeyPublic, code: GitHostCodeKeyPublic, message: "That is the public half of a key. The private one is the file without .pub."},
	{err: ErrGitHostKeyWrongPassphrase, code: GitHostCodeWrongPassphrase, message: "That isn't the key's passphrase."},
	{err: ErrGitHostKeyPassphrase, code: GitHostCodeKeyPassphrase, message: "This key needs its passphrase."},
	{err: ErrGitHostKeyWeak, code: GitHostCodeKeyWeak, message: "This kind of key is too weak. Make a new one."},
	{err: ErrGitHostKeyNotPrivate, code: GitHostCodeKeyNotPrivate, message: "That isn't a private SSH key."},
	{err: ErrGitHostKeyRecordInvalid, code: GitHostCodeCantRead, message: "This version can't read what is stored here. Update URnetwork."},
	{err: ErrGitHostAccessInvalid, code: GitHostCodeCantRead, message: "This version can't read what is stored here. Update URnetwork."},
	{err: ErrComputeComponentUnavailable, code: GitHostCodeUnavailable, message: "Git hosts outside URnetwork can't be used on this device."},
}

// err as a refusal, nil for one that is none.
func GitHostRefusalOf(err error) *GitHostRefusal {
	return gitRefusalOf(gitHostRefusals, err)
}

// err as the first of refusals that matches it, nil for none.
func gitRefusalOf(refusals []gitRefusal, err error) *GitHostRefusal {
	for _, refusal := range refusals {
		if errors.Is(err, refusal.err) {
			return &GitHostRefusal{Code: refusal.code, Message: refusal.message}
		}
	}
	return nil
}

// A stored key as the view has it.
func (self *GitHostSetup) keyView(entry *GitHostKeyEntry) (*GitHostKeyView, error) {
	public, err := entry.Record.PublicKey()
	if err != nil {
		return nil, err
	}
	view := &GitHostKeyView{
		KeyId: entry.KeyId, Name: entry.Record.Name, Public: gitHostPublicLine(public, entry.Record.Name), Type: public.Type(), Fingerprint: ssh.FingerprintSHA256(public),
		Brought: entry.Record.Brought, SavedMs: entry.Record.SavedMs, Here: entry.Here,
	}
	names := map[Id]string{}
	if 0 < len(entry.FormerSidecarIds) {
		names = self.names()
	}
	for _, sidecarId := range entry.FormerSidecarIds {
		view.FormerDevices = append(view.FormerDevices, GitHostFormerDevice{SidecarId: sidecarId, Name: names[sidecarId]})
	}
	return view, nil
}

// Reads everything the person set up, the release's hosts first among the hosts.
func (self *GitHostSetup) View(ctx context.Context) (*GitHostSetupView, error) {
	list, err := self.List(ctx)
	if err != nil {
		return nil, err
	}
	view := &GitHostSetupView{Person: list.Person, UnreadCount: list.Unread, UnreadKeyIds: list.UnreadKeyIds, Keys: []*GitHostKeyView{}, Hosts: []*GitHostView{}, Repositories: []*GitHostRepositoryView{}}
	if _, err := self.member(gitHostActChange); err == nil {
		view.CanChange = true
		if view.Person == nil {
			view.PersonWanted = self.wantsPerson()
			if suggested := self.suggest(ctx); suggested != nil && suggested.check(self.settings) == nil {
				view.Suggested = suggested
			}
		}
	} else if !errors.Is(err, ErrGitHostDevice) {
		return nil, err
	}
	if err := self.allowed(ctx); err != nil {
		if view.Off = GitHostRefusalOf(err); view.Off == nil {
			return nil, err
		}
	}
	hosts, keys := map[string]*GitHostView{}, map[Id]*GitHostKeyView{}
	for _, host := range self.hosts {
		hosts[host.Name] = &GitHostView{Host: host.Name, Known: true, KeysPage: host.KeysPage, Pins: slices.Clone(host.HostKeys)}
		view.Hosts = append(view.Hosts, hosts[host.Name])
	}
	for _, host := range list.Hosts {
		hosts[host.HostName] = &GitHostView{
			Host: host.HostName, Pins: slices.Clone(host.Pins), ConfirmedMs: host.ConfirmedMs, OwnConnection: host.OwnConnection,
			NeedsOwnConnection: self.needsOwnConnection(host.HostName),
		}
		view.Hosts = append(view.Hosts, hosts[host.HostName])
	}
	for _, entry := range list.Keys {
		key, err := self.keyView(entry)
		if err != nil {
			view.UnreadCount += 1
			view.UnreadKeyIds = append(view.UnreadKeyIds, entry.KeyId)
			continue
		}
		keys[entry.KeyId] = key
		view.Keys = append(view.Keys, key)
	}
	for _, repository := range list.Repositories {
		name, hostName := repository.Address.Name(), repository.Address.HostName()
		view.Repositories = append(view.Repositories, &GitHostRepositoryView{
			Repository: name, Address: repository.Address.Url(), Host: hostName, KeyId: repository.KeyId, AllowedMs: repository.AllowedMs,
			CloudComputers: repository.CloudComputers,
		})
		if key := keys[repository.KeyId]; key != nil {
			key.Repositories = append(key.Repositories, name)
		}
		if host := hosts[hostName]; host != nil {
			host.Repositories = append(host.Repositories, name)
		}
	}
	return view, nil
}

// Whether only the device's own connection reaches the port of a host the person confirmed.
func (self *GitHostSetup) needsOwnConnection(hostName string) bool {
	address, err := self.hostOf(hostName)
	return err == nil && gitHostOwnPort(address.Port)
}

// The host a person typed: alone, with a port, or in a repository's address.
func (self *GitHostSetup) hostOf(text string) (*GitHostAddress, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "/") && !(strings.Contains(text, "@") && strings.Contains(text, ":")) {
		// a repository of any name reads the host the same way
		text = "ssh://" + text + "/host"
	}
	return ParseGitHostAddress(text, self.hosts, self.settings)
}

// Looks at a host the person named: what stands for it, and the key it shows now. ownConnection is their yes to this
// device's own connection for that look, where they haven't given the host that yet; ErrGitHostPort asks for it.
func (self *GitHostSetup) CheckHost(ctx context.Context, confirmed bool, text string, ownConnection bool) (*GitHostCheck, error) {
	address, err := self.hostOf(text)
	if err != nil {
		return nil, err
	}
	if known := gitHostNamed(self.hosts, address.Host); known != nil {
		return &GitHostCheck{Host: known.Name, State: GitHostCheckKnown, Pins: slices.Clone(known.HostKeys)}, nil
	}
	access, err := self.Access(ctx, address)
	if err != nil {
		return nil, err
	}
	hostName := address.HostName()
	allowed := access.ownConnection(hostName)
	if ownConnection && !allowed && !confirmed {
		return nil, ErrGitHostUnconfirmed
	}
	shown, err := self.HostKey(ctx, address, ownConnection || allowed)
	if err != nil {
		return nil, err
	}
	check := &GitHostCheck{Host: hostName, State: GitHostCheckNew, Shown: &shown, Pins: slices.Clone(access.pins(hostName))}
	switch {
	case slices.Contains(check.Pins, shown):
		check.State = GitHostCheckConfirmed
	case 0 < len(check.Pins):
		check.State = GitHostCheckChanged
	}
	return check, nil
}

// Pins what the person compared for a host they named (ConfirmHost). It's the key they saw and no other: a host that
// shows another by the next session is refused there.
func (self *GitHostSetup) ConfirmNamedHost(ctx context.Context, confirmed bool, text string, pin GitHostKeyPin, ownConnection bool) error {
	address, err := self.hostOf(text)
	if err != nil {
		return err
	}
	if gitHostNamed(self.hosts, address.Host) != nil {
		return errGitHostKnown
	}
	return self.ConfirmHost(ctx, confirmed, address, pin, ownConnection)
}

// Forgets a host the person named (RemoveHost).
func (self *GitHostSetup) RemoveNamedHost(ctx context.Context, confirmed bool, text string) error {
	address, err := self.hostOf(text)
	if err != nil {
		return err
	}
	if gitHostNamed(self.hosts, address.Host) != nil {
		return errGitHostKnown
	}
	return self.RemoveHost(ctx, confirmed, address.HostName())
}

// Puts a repository on the person's list by the address they typed, or gives one that is there another key. A zero
// keyId keeps its key, else takes the one its host's other repositories use, else the only one. A host nobody confirmed
// is refused, so nothing stands on the list that couldn't be opened. It is the person's own act, no answer to a request:
// what waits on this device for the same repository is withdrawn, and goes on by the list. cloudComputers says whether their
// agents on their cloud computers may use it too, nil for as it stands: a new one's may not.
func (self *GitHostSetup) AllowAddress(ctx context.Context, confirmed bool, text string, keyId Id, cloudComputers *bool) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	address, err := ParseGitHostAddress(strings.TrimSpace(text), self.hosts, self.settings)
	if err != nil {
		return err
	}
	access, err := self.Access(ctx, address)
	if err != nil {
		return err
	}
	if err := self.hostReady(access, address); err != nil {
		return err
	}
	held := access.Repository(address.Name())
	if keyId == (Id{}) && held != nil {
		keyId = held.KeyId
	}
	if keyId == (Id{}) {
		if keyId, err = self.keyFor(ctx, address); err != nil {
			return err
		}
	}
	cloud := held != nil && held.CloudComputers
	if cloudComputers != nil {
		cloud = *cloudComputers
	}
	if err := self.SetRepository(ctx, confirmed, address, keyId, cloud); err != nil {
		return err
	}
	if self.added != nil {
		self.added(ctx, address.Name())
	}
	return nil
}
