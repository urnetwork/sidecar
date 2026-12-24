//go:build !ios_extension && !sidecar_http

// The outside git hosts whose ways in and host keys come with the release (DESIGN-THIRD-PASS.md entry 6, §57; CO-191).
// Each is reached at the name and port it documents for SSH on 443, which an exit of URnetwork carries, where port 22
// it does not (connect/ip_security_cfaa.go). The fingerprints are the ones each host publishes, read on 2026-12-23:
//
//	github.com     docs.github.com, "GitHub's SSH key fingerprints" and "Using SSH over the HTTPS port"
//	gitlab.com     docs.gitlab.com, "GitLab.com settings"
//	bitbucket.org  bitbucket.org/site/ssh, and support.atlassian.com's "Port 22 is blocked on local network" and
//	               "Bitbucket Cloud SSH host key rotation - FAQ", which gives altssh.bitbucket.org the same keys
//
// They were read in that documentation alone, and no host was asked. Before a release its builder compares each with what
// the host shows (ssh-keyscan -p 443 of DialHost).
//
// Any other host's key is the person's to confirm (git_host_access.go). The table is never changed once made.

package sidecar

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// A host of the table.
type GitHost struct {
	// The name an address, the list and a card show.
	Name string
	// Every other name of the same host an address may use.
	Aliases []string
	// Where its SSH answers.
	DialHost string
	DialPort int
	// Its host keys' types and SHA256 fingerprints.
	HostKeys []GitHostKeyPin
	// Its own page for adding a key.
	KeysPage string
}

// One host key as it is pinned: its type and its fingerprint, as `ssh-keygen -l` writes it.
type GitHostKeyPin struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// The table of a release.
func DefaultGitHosts() []*GitHost {
	return []*GitHost{
		{
			Name: "github.com", Aliases: []string{"ssh.github.com", "www.github.com"}, DialHost: "ssh.github.com", DialPort: 443,
			HostKeys: []GitHostKeyPin{
				{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"},
				{Type: ssh.KeyAlgoECDSA256, Fingerprint: "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"},
				{Type: ssh.KeyAlgoRSA, Fingerprint: "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"},
			},
			KeysPage: "https://github.com/settings/ssh/new",
		},
		{
			Name: "gitlab.com", Aliases: []string{"altssh.gitlab.com"}, DialHost: "altssh.gitlab.com", DialPort: 443,
			HostKeys: []GitHostKeyPin{
				{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8"},
				{Type: ssh.KeyAlgoECDSA256, Fingerprint: "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw"},
				{Type: ssh.KeyAlgoRSA, Fingerprint: "SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ"},
			},
			KeysPage: "https://gitlab.com/-/user_settings/ssh_keys",
		},
		{
			Name: "bitbucket.org", Aliases: []string{"altssh.bitbucket.org", "ssh.bitbucket.org"}, DialHost: "altssh.bitbucket.org", DialPort: 443,
			HostKeys: []GitHostKeyPin{
				{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM"},
				{Type: ssh.KeyAlgoECDSA256, Fingerprint: "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0"},
				{Type: ssh.KeyAlgoRSA, Fingerprint: "SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E"},
			},
			KeysPage: "https://bitbucket.org/account/settings/ssh-keys/",
		},
	}
}

// The host of the table a name belongs to, nil for none.
func gitHostNamed(hosts []*GitHost, name string) *GitHost {
	for _, host := range hosts {
		if host.Name == name || slices.Contains(host.Aliases, name) {
			return host
		}
	}
	return nil
}
