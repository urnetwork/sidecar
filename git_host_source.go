//go:build !ios_extension && !sidecar_http

// A Sidecar's outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): what its person set up, over its own seal,
// evs and egress, and what its Harness's git tool opens a session with.
//
//	policy   the compute block's git object, read at each open: off turns every outside host off for the network's
//	         members, and egress names the way out, auto unless it says. A policy this device hasn't read refuses
//	way out  a window of that egress for each session (git_host_dial.go), or the device's own connection for a host the
//	         person gave it (git_host_own.go). It never falls back to another
//	where    the person's own devices, a browser that keeps their key among them. A cloud computer has no list and no key:
//	         its source asks those devices (git_host_cloud.go)
//	settled  a use of either approval kind whose end nobody saw is looked up on the list, or at the host

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"runtime"
)

// The component's name (compute_sidecar.go).
const gitHostComponentName = "git-hosts"

// This device changed the person's outside git hosts, or an agent's commit wants their name (GitHostSetupView.PersonWanted).
// It carries nothing of either: who shows the setup reads it again.
const SidecarEventGitHosts SidecarEventKind = "git_hosts"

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
	egress := &gitHostEgress{dialer: &sidecarServiceEgressDialer{sidecar: sidecar, direct: direct}, choice: sidecar.gitHostRoute, own: direct, ownNever: runtime.GOOS == "js"}
	setup, err := newGitHostSetup(&gitHostSetupArgs{
		Sealer: sealer,
		Repos:  &connectionSidecarRepos{deviceSealSidecarStore: deviceSealSidecarStore{sidecar: sidecar}},
		Hosts:  DefaultGitHosts(),
		Allowed: func(ctx context.Context) error {
			_, err := sidecar.gitHostRoute()
			return err
		},
		Dial:    egress.Dial,
		DialOwn: egress.DialOwn, OwnAllowed: egress.OwnAllowed,
		Clock:   sidecar.clock,
		Log:     sidecar.log,
		Names:   sidecar.deviceNames,
		Network: &gitRepositorySidecarNetwork{sidecar: sidecar},
		Suggest: sidecar.suggestedGitPerson,
		Added:   sidecar.withdrawRepositoryUses,
		Made:    sidecar.withdrawRepositoryCreates,
		Gate:    sidecar.openHarnessSave,
		Changed: func() { sidecar.emitEvent(SidecarEvent{Kind: SidecarEventGitHosts}) },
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
	setup.unregisterGates = append(setup.unregisterGates, unregister,
		sidecar.registerEffectLookup(SidecarActionRepositoryCreate, setup.repositoryCreateLookup, true),
		sidecar.registerEffectLookup(SidecarActionGitRepositoryUse, gitRepositoryUseLookup(sidecar.gitHostAccess(setup)), true),
		sidecar.registerEffectLookup(SidecarActionGitPush, gitHostPushLookup(sidecar.gitHostApproved(setup)), true))
	return setup, nil
}

// Withdraws this device's own requests to put a repository on the person's list, once they did so themselves: an agent
// that waits for the answer looks at the list again (gitHostCall.permit). A computer's unlock approves nothing that
// lasts, so for a person who has only a computer this is the way to say yes (§57.4). What can't be withdrawn waits on.
func (self *Sidecar) withdrawRepositoryUses(ctx context.Context, name string) {
	approver, err := self.ApprovalApprover()
	if err == nil {
		err = approver.cancelRepositoryUses(ctx, name)
	}
	if err != nil && ctx.Err() == nil {
		// a repository's name may be in the error, so it is not said (I-13)
		self.log.Warningf("[git]a request for a repository that was added since was not withdrawn")
	}
}

// Cancels each waiting request of this device's to put the repository of that name on the list, by the person's
// confirmed act.
func (self *ApprovalApprover) cancelRepositoryUses(ctx context.Context, name string) error {
	_, identity, _, err := self.standing()
	if err != nil {
		return err
	}
	pending, err := self.log.Pending(ctx)
	if err != nil {
		return err
	}
	errs := []error{}
	for _, waiting := range pending {
		if waiting.Request == nil || recordIdOf(waiting.Request.Request.GetRequesterSidecarId()) != identity.SidecarId ||
			SidecarActionKind(waiting.Request.Action.Action.GetKind()) != SidecarActionGitRepositoryUse {
			continue
		}
		use, err := parseGitRepositoryUse(waiting.Request.Action.Action.GetDeviceAction())
		if err != nil || use.Repository != name || use.Reason != GitHostAskFirst {
			continue
		}
		errs = append(errs, self.Cancel(ctx, waiting.Request.ApprovalId(), SidecarActConfirmed))
	}
	return errors.Join(errs...)
}

// This Sidecar's setup, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) GitHostSetup() (*GitHostSetup, error) {
	return sidecarComputeComponent[GitHostSetup](self, gitHostComponentName)
}

// The user of a network's address for git (R-GITH-9): git@<you>.ur.network.
const gitPersonSuggestedUser = "git"

// The network's name and its address for git, for a person who set none. Nil in a team, whose name and git@ are
// everybody's, and while this device doesn't know whether it is one or what the network is called.
func (self *Sidecar) suggestedGitPerson(ctx context.Context) *GitPerson {
	network := &gitRepositorySidecarNetwork{sidecar: self}
	if limits, ok := self.StorageLimits(); !ok || limits == nil || network.hasTeam() {
		return nil
	}
	networkId := self.knownNetworkId()
	if networkId == nil {
		return nil
	}
	if labels, err := self.NetworkLabels(); err == nil {
		for _, row := range labels.Networks() {
			if row.NetworkId == *networkId {
				if person := gitPersonOf(row); person != nil {
					return person
				}
			}
		}
	}
	if _, row, err := self.networkLabelZoneRow(ctx); err == nil {
		return gitPersonOf(row)
	}
	return nil
}

// The name and email a network's row gives: by the alias it chose, else by its label. Nil where it has neither.
func gitPersonOf(row NetworkLabelRow) *GitPerson {
	label := cmp.Or(row.Alias, row.Label)
	if label == "" || row.Root == "" {
		return nil
	}
	return &GitPerson{Name: cmp.Or(row.LegacyName, label), Email: gitPersonSuggestedUser + "@" + label + "." + row.Root}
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
	return &gitHostOpenArgs{Hosts: self.hosts, Settings: self.settings, Authority: self, Run: run, Dial: self.dial, DialOwn: self.dialOwn}
}

// What a lookup opens the repository of an approved push with.
func (self *GitHostSetup) openApproved(ctx context.Context, repository string) (*gitHostOpenArgs, error) {
	return gitHostOpenApproved(self.sessionArgs(&gitHostApprovedRun{repository: repository}), repository)
}

// args for the repository of an approved push, whose run is that push's alone.
func gitHostOpenApproved(args *gitHostOpenArgs, repository string) (*gitHostOpenArgs, error) {
	address := gitHostNameAddress(repository, args.Settings)
	if address == nil {
		return nil, ErrGitHostAddressInvalid
	}
	args.Address = address.Url()
	return args, nil
}

// How a yes whose end nobody saw is held to the person's list: this device's own, or as their devices say it.
func (self *Sidecar) gitHostAccess(setup *GitHostSetup) func(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error) {
	return func(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error) {
		if cloud := self.gitHostCloud(); cloud != nil {
			return (&gitHostCloudAuthority{cloud: cloud}).Access(ctx, address)
		}
		return setup.Access(ctx, address)
	}
}

// What a push whose end nobody saw is looked up with, the same way.
func (self *Sidecar) gitHostApproved(setup *GitHostSetup) func(ctx context.Context, repository string) (*gitHostOpenArgs, error) {
	return func(ctx context.Context, repository string) (*gitHostOpenArgs, error) {
		if cloud := self.gitHostCloud(); cloud != nil {
			args, err := cloud.Open(&gitHostApprovedRun{repository: repository})
			if err != nil {
				return nil, err
			}
			return gitHostOpenApproved(args, repository)
		}
		return setup.openApproved(ctx, repository)
	}
}

// Reads the key a host that isn't in the release's table shows, for the person to compare and confirm. ErrGitHostPort
// says that no way out carries its port: the page then asks whether git may use the device's own connection there, and
// their yes to that is ownConnection.
func (self *GitHostSetup) HostKey(ctx context.Context, address *GitHostAddress, ownConnection bool) (GitHostKeyPin, error) {
	if !address.valid(self.settings) || gitHostNamed(self.hosts, address.Host) != nil {
		return GitHostKeyPin{}, ErrGitHostAddressInvalid
	}
	if err := self.allowed(ctx); err != nil {
		return GitHostKeyPin{}, err
	}
	dial := self.dial
	if ownConnection {
		dial = self.dialOwn
	}
	return probeGitHostKey(ctx, dial, address, self.settings)
}

// A person's outside hosts, as one device's Harness uses them.
type gitHostSource interface {
	// What a session opens with, for a run: its address, program and push are the caller's to set.
	Open(run gitHostRun) (*gitHostOpenArgs, error)
	// Where a repository's store is on this device, nil for nowhere, as on a page, whose worktrees keep their own.
	Place(address *GitHostAddress) gitStorePlace
	// Whether a yes to a repository would open it: there is a key for it, and its host is known. Nobody is asked
	// before.
	Ready(ctx context.Context, address *GitHostAddress) error
	// Puts a repository on the person's list, or opens it to their cloud computers: what a git_repository_use the
	// person approved does. The same again changes nothing.
	Allow(ctx context.Context, address *GitHostAddress, reason GitHostAskReason) error
	// Hears that a commit waits for the person's name and email.
	WantPerson()
}

// A gitHostSource whose list and keys are on the person's other devices.
type gitHostWaker interface {
	// Waits a while for one of them to answer, once the person said yes to that.
	Wake(ctx context.Context, address *GitHostAddress)
}

// A device's Harness as it uses the setup. See gitHostSource.
type gitHostDevice struct {
	*GitHostSetup
	sidecar *Sidecar
}

// A gitHostSource that knows the person too, whose name and email commits on outside hosts carry.
type gitHostPersonSource interface {
	gitHostSource
	Person(ctx context.Context) (*GitPerson, error)
}

// The outside hosts the Sidecar's git tool may use: a cloud computer's are the person's devices' to open. Nil on an
// enclave that works for nobody, and on a page that isn't the person's device.
func (self *Sidecar) gitHostDevice() gitHostPersonSource {
	if self.webFetchEnclave() {
		if cloud := self.gitHostCloud(); cloud != nil {
			return cloud
		}
		return nil
	}
	setup, err := self.GitHostSetup()
	if err != nil {
		return nil
	}
	if runtime.GOOS == "js" {
		// a page that may hold none of its person's keys, a burner's and a share's among them
		if _, err := setup.member(gitHostActUse); err != nil {
			return nil
		}
	}
	return &gitHostDevice{GitHostSetup: setup, sidecar: self}
}

// See gitHostSource.
func (self *gitHostDevice) Open(run gitHostRun) (*gitHostOpenArgs, error) {
	if self.sidecar.webFetchEnclave() {
		return nil, ErrGitHostDevice
	}
	return self.sessionArgs(run), nil
}

// See gitHostSource.
func (self *gitHostDevice) Place(address *GitHostAddress) gitStorePlace {
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil
	}
	directory := client.gitHostStoreDirectory(address.Url())
	if directory == "" {
		return nil
	}
	return &gitStoreOsPlace{directory: directory}
}
