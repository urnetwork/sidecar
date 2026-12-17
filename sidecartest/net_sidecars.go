// The tier a Net's sidecars run on (§22.4, Q-TEST-1, TEST-M1-08): what a sidecar's api, its auth keys, its client
// generations and its network's log are, when NetSettings.Sidecars gives one in place of T2's FakeApi and the exchange's
// fake platform (core_enroll.go). On T3 it is server's (sidecart3): T3Api in process, server's exchange, and a T3World
// network bound to this Net, so a row that adds sidecars runs them where production enrolls a device, and a row that
// passed on T2's fakes either passes there too or diverges (Q-TEST-1). One builder serves both tiers: a schedule calls
// StartSidecar, AddSidecarIn, NewAuthKey and RouteConfigLog on the Net, never a tier's own type.
//
// What the tier's platform cannot do, the Net refuses rather than fakes: a sidecar's platform reachability and a
// refused credential on its newest client (TestSidecar.SetPlatformReachable, CloseAuthorization) are the exchange's
// fake platform's seams, so on a tier each is kept as unapplied (Net.Unapplied), and fault.Run fails a row that asked
// for one. A tier's sidecars open no client of the Net's exchange, so they reach neither the fake contract issuer nor
// the ControlId sink, and their frames are not in the capture's CC2.
//
// The Net builds its tier at its first sidecar or key, so a Net with none needs nothing a tier needs, and closes it at
// its end, after every sidecar it started has closed and before its engines and host close. A tier is safe for
// concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a Net's sidecars run on in place of the FakeApi and the exchange's fake platform.
type NetSidecarTier interface {
	// Ties settings, a sidecar named name's, to the tier: its api, auth, platform and service urls, and the platform its
	// client generations open on (SidecarSettings.Connect.Platform). The Net has set the sidecar's clock, log and
	// keychain first, which the tier keeps unless its platform cannot run on them.
	FillSidecarSettings(name string, settings *sidecar.SidecarSettings) error
	// A one-use auth key enrolling in args.NetworkId, as POST /network/auth-keys mints one, lapsing args.Timeout after
	// the tier's mint (zero: an hour, as the FakeApi's), judged on the Net's clock. The tier makes and funds the
	// network at its first key. A tier refuses what it cannot mint, such as a tagged or ephemeral key, rather than
	// mint another.
	NewAuthKey(ctx context.Context, args *FakeApiAuthKeyArgs) (string, error)
	// Puts networkId's log on api from now on, so a statement a sidecar of the network posts (POST
	// /network/config/delta) goes to the sequencer the network's readers read, through the tier's own route and its
	// checks; nil ends it. A tier refuses an api it cannot put there.
	RouteConfigLog(networkId sidecar.Id, api AdmissionApi) error
	// Ends what the tier runs. The Net calls it once, after closing every sidecar it started.
	Close()
}

// The Net's sidecar tier, built at the first ask, or what building it failed with, and whether the Net closed it.
type netSidecars struct {
	once      sync.Once
	tier      NetSidecarTier
	err       error
	closeOnce sync.Once
}

// Whether this Net's sidecars run on a tier rather than on the FakeApi and the exchange's fake platform.
func (self *Net) OnSidecarTier() bool {
	return self.settings.Sidecars != nil
}

// The tier, built at the first call, or what building it failed with. A Net with no NetSettings.Sidecars has none, and
// nil comes back with no error. The build runs with the caller's baton given up (BarrierDriver.Blocking): it is real
// I/O no barrier sees, and an actor waiting for another's build while it held the baton would keep that build from
// ever handing back.
func (self *Net) sidecarTier() (NetSidecarTier, error) {
	if self.settings.Sidecars == nil {
		return nil, nil
	}
	self.barriers.Blocking(func() {
		self.sidecars.once.Do(func() {
			if self.ctx.Err() != nil {
				self.sidecars.err = errNetClosed
				return
			}
			tier, err := self.settings.Sidecars(self.ctx, self)
			if err != nil {
				self.sidecars.err = fmt.Errorf("the Net's sidecar tier did not start: %w", err)
				return
			}
			if tier == nil {
				self.sidecars.err = errors.New("the Net's sidecar tier builder gave no tier")
				return
			}
			self.sidecars.tier = tier
		})
	})
	return self.sidecars.tier, self.sidecars.err
}

// Closes the tier, once, after the Net's sidecars: a tier never built is never built now.
func (self *Net) closeSidecarTier() {
	self.sidecars.once.Do(func() {
		self.sidecars.err = errNetClosed
	})
	self.sidecars.closeOnce.Do(func() {
		if self.sidecars.tier != nil {
			self.sidecars.tier.Close()
		}
	})
}

// A one-use auth key enrolling in args.NetworkId: the tier's (NetSidecarTier.NewAuthKey), or the FakeApi's on T2.
func (self *Net) NewAuthKey(ctx context.Context, args *FakeApiAuthKeyArgs) (string, error) {
	tier, err := self.sidecarTier()
	if err != nil {
		return "", err
	}
	if tier != nil {
		var bearer string
		self.barriers.Blocking(func() {
			bearer, err = tier.NewAuthKey(ctx, args)
		})
		return bearer, err
	}
	api, err := self.Api()
	if err != nil {
		return "", err
	}
	return api.NewAuthKey(args), nil
}

// A tier that also runs a network owner's admin commands as an app's network credential does (§7.8): each command under a
// one-command admin token bound to it and a DPoP proof dated on the Net's clock. A world whose product path runs an
// admin command, the cloud wizard's invite on POST /network/auth-keys above all (QD-1539), runs that path on such a
// tier; on T2, and on a tier without it, the world keeps to NewAuthKey.
type NetSidecarTierAdminCommands interface {
	// The runner of networkId's owner's admin commands. The tier makes and funds the network at its first ask, as
	// NewAuthKey does. A tier refuses a command it cannot run for the owner rather than run another.
	AdminCommands(ctx context.Context, networkId sidecar.Id) (sidecar.EnclaveAdminCommandRunner, error)
}

// networkId's owner's admin command runner on the Net's tier (NetSidecarTierAdminCommands), each command run with the
// caller's baton given up, as NewAuthKey's mint is: real I/O no barrier sees. nil with no error on a Net whose sidecars
// run on T2's FakeApi, which runs no admin command, or on a tier that runs none.
func (self *Net) AdminCommands(ctx context.Context, networkId sidecar.Id) (sidecar.EnclaveAdminCommandRunner, error) {
	tier, err := self.sidecarTier()
	if err != nil {
		return nil, err
	}
	adminTier, ok := tier.(NetSidecarTierAdminCommands)
	if !ok {
		return nil, nil
	}
	var runner sidecar.EnclaveAdminCommandRunner
	self.barriers.Blocking(func() {
		runner, err = adminTier.AdminCommands(ctx, networkId)
	})
	if err != nil {
		return nil, err
	}
	if runner == nil {
		return nil, errors.New("the Net's sidecar tier gave no admin command runner")
	}
	return &netAdminCommands{net: self, runner: runner}, nil
}

// A tier's admin command runner, each command with the caller's baton given up.
type netAdminCommands struct {
	net    *Net
	runner sidecar.EnclaveAdminCommandRunner
}

func (self *netAdminCommands) RunAdminCommand(ctx context.Context, command *sidecar.AdminCommand) ([]byte, error) {
	var answer []byte
	var err error
	self.net.barriers.Blocking(func() {
		answer, err = self.runner.RunAdminCommand(ctx, command)
	})
	return answer, err
}

// Puts networkId's log on api, so what the network's sidecars post goes to the sequencer its readers read: the tier's
// route (NetSidecarTier.RouteConfigLog), or on T2 the FakeApi's (FakeApi.RouteConfigDelta). nil ends it.
func (self *Net) RouteConfigLog(networkId sidecar.Id, api AdmissionApi) error {
	tier, err := self.sidecarTier()
	if err != nil {
		return err
	}
	if tier != nil {
		return tier.RouteConfigLog(networkId, api)
	}
	fakeApi, err := self.Api()
	if err != nil {
		return err
	}
	if api == nil {
		fakeApi.RouteConfigDelta(networkId, nil)
		return nil
	}
	fakeApi.RouteConfigDelta(networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		return api.AppendStatement(ctx, networkId, signedBytes)
	})
	return nil
}

// Records what a row asked of a tier's sidecar that the tier cannot apply (Net.Unapplied).
func (self *Net) refuseOnSidecarTier(asked string) {
	self.exchange.refuseOnPlatform(asked)
}
