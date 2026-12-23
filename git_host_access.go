//go:build !ios_extension && !sidecar_http

// What a person allowed on outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the repositories their agents
// may use, each with the SSH key that opens it, and the keys of hosts they confirmed. It is one record of the person's,
// written by their own acts alone, where no agent's tool reaches (harness_guard.go's secret row). A record that doesn't
// read, of a newer format or with a field this build doesn't know, is refused whole, so nothing in it that narrows is
// ever passed over.
//
// A record is its reader's: never changed once read.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// The record's format.
const gitHostAccessFormat = 1

// A list that doesn't read: every outside repository is refused until it does.
var ErrGitHostAccessInvalid = errors.New("git: the list of allowed repositories can't be read")

// One repository the person allowed.
type GitHostRepository struct {
	// The address as the person allowed it, whose path the host is sent.
	Address GitHostAddress `json:"address"`
	// The key that opens it.
	KeyId Id `json:"key_id"`
	// Whether agents on the person's cloud computers may use it too, where what they read can reach the internet.
	CloudComputers bool `json:"cloud_computers,omitempty"`
}

// The keys the person confirmed for a host that isn't in the release's table.
type GitHostConfirmed struct {
	// The host, with its port where its addresses name one.
	HostName string          `json:"host"`
	Pins     []GitHostKeyPin `json:"keys"`
}

// The record.
type GitHostAccess struct {
	Format       int                  `json:"format"`
	Repositories []*GitHostRepository `json:"repositories"`
	Hosts        []*GitHostConfirmed  `json:"hosts"`
}

// Reads a record, refusing one that doesn't hold.
func ParseGitHostAccess(content []byte, settings *GitHostSettings) (*GitHostAccess, error) {
	access := &GitHostAccess{}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(access); err != nil {
		return nil, ErrGitHostAccessInvalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrGitHostAccessInvalid
	}
	if err := access.check(settings); err != nil {
		return nil, err
	}
	return access, nil
}

// Whether every row holds and stands once.
func (self *GitHostAccess) check(settings *GitHostSettings) error {
	if self.Format != gitHostAccessFormat || settings.RepositoryCount < len(self.Repositories) || settings.HostCount < len(self.Hosts) {
		return ErrGitHostAccessInvalid
	}
	names := map[string]bool{}
	for _, repository := range self.Repositories {
		if repository == nil || !repository.Address.valid(settings) || repository.KeyId == (Id{}) || names[repository.Address.Name()] {
			return fmt.Errorf("%w: a repository's row", ErrGitHostAccessInvalid)
		}
		names[repository.Address.Name()] = true
	}
	hostNames := map[string]bool{}
	for _, host := range self.Hosts {
		if host == nil || hostNames[host.HostName] || len(host.Pins) == 0 || slices.ContainsFunc(host.Pins, func(pin GitHostKeyPin) bool { return !gitHostPinValid(pin) }) {
			return fmt.Errorf("%w: a host's row", ErrGitHostAccessInvalid)
		}
		hostNames[host.HostName] = true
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
	for _, host := range self.Hosts {
		if host.HostName == hostName {
			return host.Pins
		}
	}
	return nil
}
