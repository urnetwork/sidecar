//go:build !ios_extension

// Which repository on an outside git host is meant (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146), for
// the person's list, a session's run file and every card: the host and the path whole, without the first slash and a last
// .git, a port or a user named only where it isn't the usual one. ASCII alone, in the characters git_host_address.go's
// grammar names, so no two repositories look alike, and compared letter for letter. A host that isn't of the release's
// table may have one repository at x, another at /x and a third at x.git: the card that asks for one there says its path
// as it is sent too, where that isn't the name's (GitRepositoryUse.Path).
//
// Pure and safe for concurrent use.

package sidecar

import (
	"strconv"
	"strings"
)

// The user a host's git answers to, where an address names none.
const gitHostDefaultUser = "git"

// SSH's own port.
const gitHostDefaultPort = 22

// A repository on an outside host.
type GitHostAddress struct {
	User string `json:"user"`
	// The host's name, for a host of the table its own.
	Host string `json:"host"`
	// The port the address names, 0 for the host's usual one.
	Port int `json:"port,omitempty"`
	// The path as it was written.
	Path string `json:"path"`
}

// Why a repository waits for the person.
type GitHostAskReason string

const (
	// It isn't on their list.
	GitHostAskFirst GitHostAskReason = "first"
	// It is, but not for their cloud computers.
	GitHostAskCloud GitHostAskReason = "cloud"
	// It is, and this session has read something untrusted and hasn't opened it yet.
	GitHostAskAgain GitHostAskReason = "again"
	// One of the person's, which they didn't choose for the scheduled program that asks.
	GitHostAskScheduled GitHostAskReason = "scheduled"
	// It is allowed on their cloud computers, and one of them needs a device of the person that has the SSH key: none
	// answered it (git_host_cloud.go).
	GitHostAskAway GitHostAskReason = "away"
)

// Whether a yes for this reason is given to the session that asked alone, and changes nothing on the person's list.
func (self GitHostAskReason) session() bool {
	return self == GitHostAskAgain || self == GitHostAskScheduled || self == GitHostAskAway
}

// Whether text is one label of a DNS name, in lowercase.
func gitHostLabelValid(label string) bool {
	if len(label) == 0 || 63 < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range []byte(label) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Whether text is a host's name.
func gitHostNameValid(host string) bool {
	labels := strings.Split(host, ".")
	if 253 < len(host) || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !gitHostLabelValid(label) {
			return false
		}
	}
	// a last label of digits alone would be an address in digits
	last := labels[len(labels)-1]
	return strings.ContainsFunc(last, func(c rune) bool { return 'a' <= c && c <= 'z' })
}

// Whether text is a user's name as an address may hold one.
func gitHostUserValid(user string) bool {
	if len(user) == 0 || 32 < len(user) {
		return false
	}
	for at, c := range []byte(user) {
		letter := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_'
		if !letter && (at == 0 || !('0' <= c && c <= '9' || c == '-')) {
			return false
		}
	}
	return true
}

// Whether text is a path of the grammar, a first slash allowed.
func gitHostPathValid(path string, settings *GitHostSettings) bool {
	if settings.PathByteCount < len(path) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if settings.PathPartCount < len(parts) {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || settings.PathPartByteCount < len(part) || part == "." || part == ".." || part[0] == '-' {
			return false
		}
		for _, c := range []byte(part) {
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return parts[len(parts)-1] != ".git"
}

// Whether an address read from a record is one the grammar gives.
func (self *GitHostAddress) valid(settings *GitHostSettings) bool {
	return gitHostUserValid(self.User) && gitHostNameValid(self.Host) && gitHostPathValid(self.Path, settings) &&
		0 <= self.Port && self.Port <= 65535 && self.Port != gitHostDefaultPort
}

// Which repository it is, whole: see the file header.
func (self *GitHostAddress) Name() string {
	name := self.HostName() + "/" + strings.TrimSuffix(strings.TrimPrefix(self.Path, "/"), ".git")
	if self.User != gitHostDefaultUser {
		return self.User + "@" + name
	}
	return name
}

// The host, with its port where the address names one.
func (self *GitHostAddress) HostName() string {
	if self.Port != 0 {
		return self.Host + ":" + strconv.Itoa(self.Port)
	}
	return self.Host
}

// Whether name is one GitHostAddress.Name gives.
func gitHostNameHolds(name string, settings *GitHostSettings) bool {
	return gitHostNameAddress(name, settings) != nil
}

// An address of the repository of that name, whose path may lack what the name leaves out; nil for no such name.
func gitHostNameAddress(name string, settings *GitHostSettings) *GitHostAddress {
	address := &GitHostAddress{User: gitHostDefaultUser}
	host, path, found := strings.Cut(name, "/")
	if !found {
		return nil
	}
	if user, rest, named := strings.Cut(host, "@"); named {
		address.User, host = user, rest
	}
	if bare, port, named := strings.Cut(host, ":"); named {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 {
			return nil
		}
		host, address.Port = bare, number
	}
	address.Host, address.Path = host, path
	if !address.valid(settings) || address.Name() != name {
		return nil
	}
	return address
}
