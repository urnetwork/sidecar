//go:build !ios_extension && !sidecar_http

// The address of a repository on an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146):
// what a person or an agent writes, read by one strict grammar, ASCII alone, before anything looks at it. So two
// repositories never look alike on a card, and nothing in a path can end a quote or become an option on the host.
//
//	[<user>@]<host>:<path>              as git writes it; the user is git where none is named
//	ssh://[<user>@]<host>[:<port>]/<path>
//	https://<host>/<path>               a page's address, for a host of the table alone, which is then reached by SSH
//
//	host   a DNS name of two labels or more, read in lowercase; no address in digits, no trailing dot
//	path   1 to PathPartCount parts of a-z, A-Z, 0-9, dot, underscore and dash; none is "." or "..", none begins with
//	       a dash
//	port   only ssh:// names one: after <host>: a first part of digits alone, which reads as a port and is a path, is
//	       refused, but for a host of the table, whose port is fixed
//
// What the forms have in common is GitHostAddress and its Name (approval_git_host_name.go). The host is sent the path as the
// person's list holds it, never the text an agent sent (git_host_open.go).
//
// Pure and safe for concurrent use. An error never repeats an address, since repositories' names stay out of logs.

package sidecar

import (
	"errors"
	"strconv"
	"strings"
)

var (
	// An address that is none of the grammar's forms.
	ErrGitHostAddressInvalid = errors.New("git: not a repository's address: write it as git@<host>:<owner>/<name>")
	// An address of another kind than SSH.
	ErrGitHostAddressNotSsh = errors.New("git: an outside host is reached by SSH alone: write the address as git@<host>:<owner>/<name>")
)

// Whether a path begins with a part of digits alone.
func gitHostPortLike(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return first != "" && strings.Trim(first, "0123456789") == ""
}

// Reads an address: see the file header.
func ParseGitHostAddress(text string, hosts []*GitHost, settings *GitHostSettings) (*GitHostAddress, error) {
	if settings.AddressByteCount < len(text) {
		return nil, ErrGitHostAddressInvalid
	}
	address := &GitHostAddress{User: gitHostDefaultUser}
	authority := ""
	page, short := false, false
	if rest, found := strings.CutPrefix(text, "ssh://"); found {
		at := strings.IndexByte(rest, '/')
		if at < 0 {
			return nil, ErrGitHostAddressInvalid
		}
		authority, address.Path = rest[:at], rest[at:]
		if host, port, named := strings.Cut(authority, ":"); named {
			number, err := strconv.Atoi(port)
			if err != nil || number < 1 || 65535 < number || strconv.Itoa(number) != port {
				return nil, ErrGitHostAddressInvalid
			}
			authority, address.Port = host, number
		}
	} else if rest, found := strings.CutPrefix(text, "https://"); found {
		authority, address.Path, _ = strings.Cut(rest, "/")
		address.Path = strings.TrimSuffix(address.Path, "/")
		page = true
	} else if strings.Contains(text, "://") {
		return nil, ErrGitHostAddressNotSsh
	} else {
		host, path, found := strings.Cut(text, ":")
		if !found {
			return nil, ErrGitHostAddressInvalid
		}
		authority, address.Path, short = host, path, true
	}
	if user, host, named := strings.Cut(authority, "@"); named {
		if page || !gitHostUserValid(user) {
			return nil, ErrGitHostAddressInvalid
		}
		address.User, authority = user, host
	}
	address.Host = dnsAsciiLower(authority)
	if !gitHostNameValid(address.Host) || !gitHostPathValid(address.Path, settings) {
		return nil, ErrGitHostAddressInvalid
	}
	known := gitHostNamed(hosts, address.Host)
	switch {
	case known != nil:
		if address.Port != 0 && address.Port != known.DialPort && address.Port != gitHostDefaultPort {
			return nil, ErrGitHostAddressInvalid
		}
		// one way in for each host of the table, so one name
		address.Host, address.Port = known.Name, 0
	case short && gitHostPortLike(address.Path):
		return nil, ErrGitHostAddressInvalid
	case page:
		return nil, ErrGitHostAddressNotSsh
	case address.Port == gitHostDefaultPort:
		address.Port = 0
	}
	return address, nil
}
