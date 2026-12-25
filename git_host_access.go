//go:build !ios_extension && !sidecar_http

// What a person allowed on outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the repositories their agents
// may use, each with the SSH key that opens it, and the keys of hosts they confirmed. Each row is a file of its own in a
// repo of the person's (git_host_setup.go), so that who wrote a row is known of that row alone, and is written by the
// person's own acts, where no agent's tool reaches (harness_guard.go's secret row). A row that doesn't read, of a newer
// format or with a field this build doesn't know, refuses its repository or its host, so nothing in it that narrows is
// ever passed over.
//
// A row is its reader's: never changed once read.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// The rows' format.
const gitHostAccessFormat = 1

// A row that doesn't read: what it is about is refused until it does.
var ErrGitHostAccessInvalid = errors.New("git: what was allowed here can't be read")

// One repository the person allowed.
type GitHostRepository struct {
	Format int `json:"format"`
	// The address as the person allowed it, whose path the host is sent.
	Address GitHostAddress `json:"address"`
	// The key that opens it (GitHostKeyRecord), by its repo.
	KeyId Id `json:"key_id"`
	// Whether agents on the person's cloud computers may use it too, where what they read can reach the internet.
	CloudComputers bool `json:"cloud_computers,omitempty"`
	// When the person allowed it, in Unix milliseconds by the writing device's clock.
	AllowedMs int64 `json:"allowed_ms"`
}

// The keys the person confirmed for a host that isn't in the release's table.
type GitHostConfirmed struct {
	Format int `json:"format"`
	// The host, with its port where its addresses name one.
	HostName    string          `json:"host"`
	Pins        []GitHostKeyPin `json:"keys"`
	ConfirmedMs int64           `json:"confirmed_ms"`
	// Whether git reaches this host, at this port, over the device's own connection: the person said so after they were
	// told that the host then sees this device's address (git_host_own.go). It ends with the row.
	OwnConnection bool `json:"own_connection,omitempty"`
}

// What the person allowed, as far as it was asked for: every row, or those of one address.
type GitHostAccess struct {
	Repositories []*GitHostRepository
	Hosts        []*GitHostConfirmed
}

// Reads a repository's row, refusing one that doesn't hold.
func ParseGitHostRepository(content []byte, settings *GitHostSettings) (*GitHostRepository, error) {
	repository := &GitHostRepository{}
	if err := parseGitHostRow(content, repository); err != nil {
		return nil, err
	}
	if repository.Format != gitHostAccessFormat || !repository.Address.valid(settings) || repository.KeyId == (Id{}) {
		return nil, fmt.Errorf("%w: a repository's row", ErrGitHostAccessInvalid)
	}
	return repository, nil
}

// Reads a host's row, refusing one that doesn't hold.
func ParseGitHostConfirmed(content []byte, settings *GitHostSettings) (*GitHostConfirmed, error) {
	host := &GitHostConfirmed{}
	if err := parseGitHostRow(content, host); err != nil {
		return nil, err
	}
	address := gitHostNameAddress(host.HostName+"/a", settings)
	if host.Format != gitHostAccessFormat || address == nil || address.HostName() != host.HostName || len(host.Pins) == 0 || settings.HostPinCount < len(host.Pins) ||
		slices.ContainsFunc(host.Pins, func(pin GitHostKeyPin) bool { return !gitHostPinValid(pin) }) {
		return nil, fmt.Errorf("%w: a host's row", ErrGitHostAccessInvalid)
	}
	return host, nil
}

// content's one JSON object of into's fields, and nothing else.
func parseGitHostRow(content []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return ErrGitHostAccessInvalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrGitHostAccessInvalid
	}
	return nil
}

// The allowed repository of that name, letter for letter; nil for none.
func (self *GitHostAccess) Repository(name string) *GitHostRepository {
	for _, repository := range self.Repositories {
		if repository.Address.Name() == name {
			return repository
		}
	}
	return nil
}

// The keys the person confirmed for a host, none where they confirmed none.
func (self *GitHostAccess) pins(hostName string) []GitHostKeyPin {
	if host := self.host(hostName); host != nil {
		return host.Pins
	}
	return nil
}

// Whether the person gave a host the device's own connection.
func (self *GitHostAccess) ownConnection(hostName string) bool {
	host := self.host(hostName)
	return host != nil && host.OwnConnection
}

// The confirmed entry for a host name, or nil.
func (self *GitHostAccess) host(hostName string) *GitHostConfirmed {
	for _, host := range self.Hosts {
		if host.HostName == hostName {
			return host
		}
	}
	return nil
}
