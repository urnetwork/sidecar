//go:build !ios_extension && !sidecar_http

// A Sidecar's outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): what its person set up, over its own seal,
// evs and egress, and what its Harness's git tool opens a session with.
//
//	policy   the compute block's git object, read at each open: off turns every outside host off for the network's
//	         members, and egress names the way out, auto unless it says. A policy this device hasn't read refuses
//	way out  a window of that egress for each session (git_host_dial.go). It never falls back to another

package sidecar

import "context"

// The component's name (compute_sidecar.go).
const gitHostComponentName = "git-hosts"

// Registers the setup, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(gitHostComponentName, newSidecarGitHostSetup, (*GitHostSetup).close)
}

// The setup over sidecar's own seal, evs, policy and egress. Reads nothing of the network while it constructs.
func newSidecarGitHostSetup(sidecar *Sidecar) (*GitHostSetup, error) {
	sealer, err := newSidecarDeviceSealer(sidecar)
	if err != nil {
		return nil, err
	}
	oauth := sidecar.settings.Oauth
	if oauth == nil {
		oauth = DefaultOauthSettings()
	}
	direct, err := newSidecarServiceEgressDirect(sidecar, oauth.Egress)
	if err != nil {
		return nil, err
	}
	egress := &gitHostEgress{dialer: &sidecarServiceEgressDialer{sidecar: sidecar, direct: direct}, choice: sidecar.gitHostRoute}
	setup, err := newGitHostSetup(&gitHostSetupArgs{
		Sealer: sealer,
		Repos:  &connectionSidecarRepos{deviceSealSidecarStore: deviceSealSidecarStore{sidecar: sidecar}},
		Hosts:  DefaultGitHosts(),
		Allowed: func(ctx context.Context) error {
			_, err := sidecar.gitHostRoute()
			return err
		},
		Dial:  egress.Dial,
		Clock: sidecar.clock,
		Log:   sidecar.log,
		Poke: func() {
			if keeper, err := sidecar.DeviceSealKeeper(); err == nil {
				keeper.Poke()
			}
		},
	})
	if err != nil {
		return nil, err
	}
	// with no place in the matcher a key could reach a tool result, so the setup does not construct
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindSshKey, setup)
	if err != nil {
		return nil, err
	}
	setup.unregisterGates = append(setup.unregisterGates, unregister)
	return setup, nil
}

// This Sidecar's setup, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) GitHostSetup() (*GitHostSetup, error) {
	return sidecarComputeComponent[GitHostSetup](self, gitHostComponentName)
}

// The way out the network's policy gives outside git hosts: ErrGitHostOff where it turns them off, and an error while it
// isn't read.
func (self *Sidecar) gitHostRoute() (*ServiceEgressDialArgs, error) {
	policy, err := self.ComputePolicy()
	if err != nil {
		return nil, err
	}
	route := policy.Git()
	if !route.Enabled {
		return nil, ErrGitHostOff
	}
	return &ServiceEgressDialArgs{Egress: route.Egress, Exit: route.Exit}, nil
}

// What a session opens with on this device, for a run.
func (self *GitHostSetup) sessionArgs(run gitHostRun) *gitHostOpenArgs {
	return &gitHostOpenArgs{Hosts: self.hosts, Settings: self.settings, Authority: self, Run: run, Dial: self.dial}
}

// Reads the key a host that isn't in the release's table shows, for the person to compare and confirm.
func (self *GitHostSetup) HostKey(ctx context.Context, address *GitHostAddress) (GitHostKeyPin, error) {
	if !address.valid(self.settings) || gitHostNamed(self.hosts, address.Host) != nil {
		return GitHostKeyPin{}, ErrGitHostAddressInvalid
	}
	if err := self.allowed(ctx); err != nil {
		return GitHostKeyPin{}, err
	}
	return probeGitHostKey(ctx, self.dial, address, self.settings)
}
