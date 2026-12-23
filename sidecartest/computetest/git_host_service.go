//go:build !js

// FakeGitHost as a connection's service (git_host.go; DESIGN-COMPUTE §25, §36.7, §43.12): the definition a policy's
// services line holds for it, whose rules list its git endpoints with write access, and FakeOauthIssuer signing people
// in to it. A lane makes the host with TokenCheck set to the issuer's CheckAccessToken, each issuer user named for an
// account's login, then serves the issuer beside it, so that one egress dialer (Egress) and one pool (RootCAs) reach
// both, and what the person's connection does at the host is logged as that login's connection.

package computetest

import (
	"fmt"
	"net/url"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The scopes the definition's two features ask for, fine-grained ones the host's tokens take (identifiers).
var (
	fakeGitServiceReads  = []string{"contents:read", "pull_requests:read", "checks:read", "statuses:read", "actions:read"}
	fakeGitServiceWrites = []string{"contents:write", "pull_requests:write"}
)

// Serves the issuer's hosts on this host's listener too, under this authority. The issuer's own listener serves them
// still.
func (self *FakeGitHost) ServeIssuer(issuer *FakeOauthIssuer) error {
	if issuer == nil {
		return fmt.Errorf("%w: an issuer", ErrFakeGitArgs)
	}
	for _, host := range issuer.Hosts() {
		if self.https.handler(host) != nil {
			return fmt.Errorf("%w: %s is served already", ErrFakeGitArgs, host)
		}
		self.https.handle(host, issuer.https.handler(host))
	}
	return nil
}

// Which site's service, under which name (ServiceDefinition).
type FakeGitServiceArgs struct {
	// The policy's id and name for it; empty takes "git-host" and "Git host".
	Id   string
	Name string
	// The site its API and git endpoints are on; empty takes the first.
	WebHost string
	// Who signs people in. Required.
	Issuer *FakeOauthIssuer
	// The desktop client registered with the issuer, its redirect on /cb/<id>.
	ClientId string
	// Asks for the permission to write CI jobs with the write feature, which a push of a workflow file needs.
	Workflows bool
	// Lists GraphQL's one endpoint as a send too, the only way GitHub marks a draft ready. Only its site has one.
	Ready bool
}

// The definition of a connection to the host, checked as a policy's is: read, and write, which reaches other people's
// repository, so a push, a pull request or a merge is each a send.
func (self *FakeGitHost) ServiceDefinition(args *FakeGitServiceArgs) (*sidecar.ServiceDefinition, error) {
	if args == nil || args.Issuer == nil || args.ClientId == "" {
		return nil, fmt.Errorf("%w: a service's issuer and client", ErrFakeGitArgs)
	}
	id, name := args.Id, args.Name
	if id == "" {
		id = "git-host"
	}
	if name == "" {
		name = "Git host"
	}
	site := self.sites[0]
	if args.WebHost != "" {
		i := slices.IndexFunc(self.sites, func(site *FakeGitSite) bool { return site.WebHost == args.WebHost })
		if i < 0 {
			return nil, fmt.Errorf("%w: no site at %q", ErrFakeGitArgs, args.WebHost)
		}
		site = self.sites[i]
	}
	issuer, err := url.Parse(args.Issuer.Issuer())
	if err != nil {
		return nil, err
	}
	hosts := []string{site.WebHost}
	for _, host := range []string{site.ApiHost, site.ArchiveHost} {
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	base, err := url.Parse(site.apiBase())
	if err != nil {
		return nil, err
	}
	repository := base.Path + "/repos/*/*"
	rules := []*sidecar.ServiceRule{
		{Class: sidecar.ServiceRuleRead, Methods: []string{"GET"}, Path: "/*/*/info/refs", Feature: "read"},
		{Class: sidecar.ServiceRuleRead, Methods: []string{"POST"}, Path: "/*/*/git-upload-pack", Feature: "read"},
		{Class: sidecar.ServiceRuleSend, Methods: []string{"POST"}, Path: "/*/*/git-receive-pack", Feature: "write"},
		{Class: sidecar.ServiceRuleRead, Methods: []string{"GET", "HEAD"}, Path: repository, Feature: "read"},
		{Class: sidecar.ServiceRuleRead, Methods: []string{"GET", "HEAD"}, Path: repository + "/**", Feature: "read"},
		{Class: sidecar.ServiceRuleSend, Methods: []string{"POST", "PUT", "PATCH", "DELETE"}, Path: repository + "/**", Feature: "write"},
	}
	if args.Ready {
		if site.Dialect != FakeGitGithub || site.ApiHost == "" {
			return nil, fmt.Errorf("%w: %s has no GraphQL endpoint", ErrFakeGitArgs, site.WebHost)
		}
		rules = append(rules, &sidecar.ServiceRule{Class: sidecar.ServiceRuleSend, Methods: []string{"POST"}, Path: "/graphql", Feature: "write"})
	}
	writes, writeWords := fakeGitServiceWrites, "Push branches and open pull requests"
	if args.Workflows {
		writes, writeWords = append(slices.Clone(writes), "workflows:write"), "Push branches and CI jobs, and open pull requests"
	}
	definition := &sidecar.ServiceDefinition{
		Id:     id,
		Name:   name,
		Issuer: &sidecar.ServiceIssuer{Url: args.Issuer.Issuer(), Discovery: sidecar.ServiceDiscoveryOidc},
		Hosts:  append([]string{issuer.Hostname()}, hosts...),
		Clients: []*sidecar.ServiceDefinitionClient{{Platform: sidecar.ServicePlatformDesktop, ClientId: args.ClientId,
			Redirect: &sidecar.ServiceRedirect{Kind: sidecar.ServiceRedirectLoopback, Path: "/cb/" + id}}},
		Binding:  sidecar.ServiceBindingPerPlatform,
		Offline:  &sidecar.ServiceOffline{Kind: sidecar.ServiceOfflineImplicit},
		Identity: &sidecar.ServiceIdentity{Scopes: []string{"openid"}, Claim: "sub"},
		Features: []*sidecar.ServiceFeature{
			{Name: "read", Scopes: fakeGitServiceReads, Tools: []string{}, Words: []*sidecar.ServiceFeatureWord{{Locale: "en", Text: "Read your repositories, their pull requests and checks"}}},
			{Name: "write", Scopes: writes, Tools: []string{}, Words: []*sidecar.ServiceFeatureWord{{Locale: "en", Text: writeWords}}},
		},
		ApiHosts:             &sidecar.ServiceApiHosts{Hosts: hosts, Default: base.Hostname()},
		PathsCaseInsensitive: true,
		Rules:                rules,
		Mask:                 []string{},
		Rotation:             &sidecar.ServiceRotation{Kind: sidecar.ServiceRotationStrict},
		Revocation:           &sidecar.ServiceRevocation{Kind: sidecar.ServiceRevocationRfc7009},
		ModelRule:            sidecar.ServiceModelAny,
		Egress:               sidecar.AclComputeEgressAuto,
		Gate:                 "G-CONN-" + id,
		Disclosure:           "connect:" + id,
	}
	raw, err := definition.Json()
	if err != nil {
		return nil, err
	}
	return sidecar.ParseServiceDefinition(raw, nil)
}
