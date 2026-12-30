//go:build !ios_extension && !sidecar_http

// The approval gate of a network's own core (§5.4, §16.6; owner decision 1423). Every host that follows its network's
// config itself hosts it by this one path: ur daemon beside each network's bridge, and a phone's, a Mac's or a page's
// core as its member replica's follower stands. Without it sidecarGateDeny refuses every outward action.
//
//	sources    the standing follower's: its engine's standing grants, the approvals of requested grants in the network's
//	           log, ApprovalStates over its client, this device's safety component for a taint-driven request, and what a
//	           harness's own prompt decided where the host keeps that (ur daemon)
//	installed  only where no gate stands, so a host's own is kept
//	lookups    those of the kinds that no component of its own registers: a forward and the request to manage a
//	           device's agents, by the network's grants, a write to its zone, by its DnsClient, and a change of a cloud
//	           computer, whose part of this device comes at its first use. Each other kind's component registers its own
//	           as it opens
//	serve      the uses an earlier run of the process left open reconciled once, then the inbox's poll, which takes the
//	           decisions that came while the process slept or was gone
//	removed    with the authority it judges by: as the follower closes, refuses its log or gives way to the next
//
// It decides nothing itself. A person's own act and an agent's both file a request and wait, as with ur.

package sidecar

import (
	"context"
	"fmt"
	"sync"
)

// One gate a host installed over a standing follower.
type hostedApprovals struct {
	gate *ApprovalGate
	log  Logger

	closeOnce     sync.Once
	cancel        context.CancelFunc
	ctx           context.Context
	removeGate    func()
	removeLookups func()
}

// Hosts the network's gate over follower's authority until the answer is called or ctx ends, served from now on, or the
// error that kept it from standing, an earlier run's open use that doesn't reconcile among them. A gate that stands
// already is kept. harness is the evidence of a harness's own prompt, nil where the host keeps none, so a person is asked
// about every request. stands, nil for none, is called once the gate stands and before it looks for what was decided
// meanwhile, so that whoever watches it from there hears of that too.
func (self *SidecarConfigFollower) HostApprovals(ctx context.Context, engine *AclEngine, client *ConfigClient, harness ApprovalHarnessEvidence, stands func()) (func(), error) {
	hosted, err := self.installHostedApprovals(ctx, engine, client, harness)
	if err != nil {
		return nil, err
	}
	if stands != nil {
		stands()
	}
	if hosted.gate != nil {
		if _, err := hosted.gate.Reconcile(hosted.ctx); err != nil {
			hosted.close()
			return nil, err
		}
	}
	go hosted.runInbox()
	return hosted.close, nil
}

// Installs the gate, not yet served.
func (self *SidecarConfigFollower) installHostedApprovals(ctx context.Context, engine *AclEngine, client *ConfigClient, harness ApprovalHarnessEvidence) (*hostedApprovals, error) {
	if engine == nil || client == nil {
		return nil, ErrApprovalNoState
	}
	hosted := &hostedApprovals{log: loggerOrDefault(self.log)}
	hosted.ctx, hosted.cancel = context.WithCancel(ctx)
	hosted.removeLookups = self.registerHostedLookups(engine)
	gate, removeGate, err := self.sidecar.InstallApprovalGateIfAbsent(&ApprovalGateSources{
		Grants:      engine,
		Activations: NewAclGrantActivations(engine, client),
		States: func() (ApprovalStates, error) {
			return self.ApprovalStates(client)
		},
		Harness: harness,
		// DESIGN-COMPUTE §27.9: the device's classifier decides a taint-driven request first; with none, the person
		Auto: self.sidecar.approvalAutoEvidence(),
	})
	if err != nil {
		hosted.close()
		return nil, err
	}
	hosted.gate, hosted.removeGate = gate, removeGate
	return hosted, nil
}

// The lookups that come with the gate, whatever else this device opens: without its kind's a person's yes could be spent
// by nothing (ErrApprovalNoLookup). A device that has no client of its network's zone writes nothing there either.
func (self *SidecarConfigFollower) registerHostedLookups(engine *AclEngine) func() {
	removes := []func(){NewAclGrantFiler(self.sidecar, engine).registerRequested(), self.sidecar.registerCloudComputerLookups()}
	if zone, err := self.sidecar.Dns(); err != nil {
		loggerOrDefault(self.log).Infof("[approval]no write to the network's zone can be approved here: %s", err)
	} else {
		removes = append(removes, RegisterDnsEffectLookups(self.sidecar, zone))
	}
	return func() {
		for _, remove := range removes {
			remove()
		}
	}
}

// The lookups of a cloud computer's deletion and of its way to the internet, from the gate's start on: what was asked
// before the app started again is answered with no page of these computers open. Each opens this device's part for them,
// which registers its own in their place (InstallEnclaveLaunchHost), and tells nothing where the device has none.
func (self *Sidecar) registerCloudComputerLookups() func() {
	removes := []func(){}
	for kind, lookupOf := range map[SidecarActionKind]func(launch *EnclaveLauncher) SidecarEffectLookup{
		SidecarActionEnclaveDelete: func(launch *EnclaveLauncher) SidecarEffectLookup {
			if !launch.lifecycle.removalAvailable() {
				return nil
			}
			return launch.lifecycle.LookupRemoval
		},
		SidecarActionEnclaveEgressDirect: func(launch *EnclaveLauncher) SidecarEffectLookup {
			if launch.egress == nil {
				return nil
			}
			return launch.egress.egress.lookupDirect
		},
		SidecarActionEgressChange: func(launch *EnclaveLauncher) SidecarEffectLookup {
			if launch.egress == nil {
				return nil
			}
			filer, ok := launch.egress.egress.args.Filer.(*BridgeFiler)
			if !ok || filer == nil {
				return nil
			}
			return filer.LookupEgress
		},
	} {
		remove := self.registerEffectLookup(kind, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
			launch, err := self.EnclaveLauncher()
			if err != nil {
				return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
			}
			lookup := lookupOf(launch)
			if lookup == nil {
				return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: ErrEnclaveSettingsUnavailable}, nil
			}
			return lookup(ctx, canonical, effectKey)
		}, true)
		// nil where the device's own bridge looks its changes up already
		if remove != nil {
			removes = append(removes, remove)
		}
	}
	return func() {
		for _, remove := range removes {
			remove()
		}
	}
}

// The network's automatic decisions for its gate (DESIGN-COMPUTE §27.9; SAFE-M13-09): the running sidecar's
// SafetyAutoApprover over its safety component, record and identity key, or nil where the sidecar runs no safety
// component, so its gate files every taint-driven request for the person.
func (self *Sidecar) approvalAutoEvidence() ApprovalAutoEvidence {
	approver, err := self.SafetyAutoApprover()
	if err != nil {
		return nil
	}
	return approver
}

// The uses an earlier process left open, on a host whose person has no other way to act: an approval that doesn't read,
// or whose outcome can't be kept, spends nothing (D-CORE-15) and holds up no other, so it is logged and the gate stands.
func (self *hostedApprovals) reconcile() {
	if self.gate == nil {
		return
	}
	if _, err := self.gate.Reconcile(self.ctx); err != nil && self.ctx.Err() == nil {
		self.log.Warningf("[approval]a use of an earlier run stays open: %s", err)
	}
}

// The inbox's poll until close.
func (self *hostedApprovals) runInbox() {
	if self.gate != nil {
		self.gate.Inbox().Run(self.ctx)
	}
}

// Takes the gate away: every outward action is refused again. Idempotent.
func (self *hostedApprovals) close() {
	self.closeOnce.Do(func() {
		self.cancel()
		if self.removeGate != nil {
			self.removeGate()
		}
		self.removeLookups()
	})
}

// The follower's own gate, for a host that asked for it (SidecarConfigFollowerArgs.HostApprovals): installed right
// before the follower stands, so no caller finds the network standing with every action refused, and taken away with its
// authority. Answers the authority's removal with the gate's before it, and what serves the gate once the follower
// stands, since a lookup reads the network through it. A gate that can't be built is tried again there.
func (self *SidecarConfigFollower) hostApprovals(engine *AclEngine, client *ConfigClient, removeAuthority func()) (func(), func()) {
	var stateLock sync.Mutex
	var hosted *hostedApprovals
	removed := false
	install := func() error {
		built, err := self.installHostedApprovals(self.ctx, engine, client, nil)
		if err != nil {
			return err
		}
		keep := func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			if removed {
				return false
			}
			hosted = built
			return true
		}()
		if !keep {
			built.close()
		}
		return nil
	}
	err := install()
	remove := func() {
		current := func() *hostedApprovals {
			stateLock.Lock()
			defer stateLock.Unlock()
			removed = true
			return hosted
		}()
		if current != nil {
			current.close()
		}
		removeAuthority()
	}
	serve := func() {
		for err != nil {
			self.log.Warningf("[approval]the network's approval gate waits, and every outward action is refused: %s", err)
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.sidecar.settings.Mcp.ApprovalPollInterval):
			}
			if engineNow, _ := self.StandingPolicy(); engineNow != engine {
				return
			}
			err = install()
		}
		current := func() *hostedApprovals {
			stateLock.Lock()
			defer stateLock.Unlock()
			return hosted
		}()
		if current != nil {
			current.reconcile()
			current.runInbox()
		}
	}
	return remove, serve
}

// Every kind of outward action, in record.proto's order (§5.4).
func SidecarOutwardKinds() []SidecarActionKind {
	return append([]SidecarActionKind{}, sidecarGateKinds[:]...)
}

// Whether an outward action of kind can be asked here and, once approved, done here: nil, or what refuses it whatever
// anybody decides, ErrSidecarGateDenied with no gate and ErrApprovalNoLookup with no part that could tell after a crash
// whether it was done (record_effect.go). It asks and files nothing.
func (self *Sidecar) OutwardActionReady(kind SidecarActionKind) error {
	if !sidecarGateKindKnown(kind) {
		return ErrSidecarActionInvalid
	}
	if _, absent := self.gate().(sidecarGateDeny); absent {
		return errSidecarGateAbsent
	}
	// a machine in the person's own cloud is this device's to look up, with no provisioner (ApprovalGate.lookup)
	if kind != SidecarActionEnclaveCreate && self.effectLookup(kind) == nil {
		return fmt.Errorf("%w: kind %d", ErrApprovalNoLookup, kind)
	}
	return nil
}
