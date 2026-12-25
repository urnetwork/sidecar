// ur install-daemon and ur uninstall-daemon (§5.8, R-CORE-6): the instance's daemon as a unit of the OS's service
// manager, as the user, never idling out (unit.go), and for the default instance the native host's manifests, which
// let URnetwork's extension reach it (native_host_manifest.go). `ur indexer add` installs the unit if absent through
// installDaemonUnitIfAbsent (CORE-M2-09; the command is TEAM-M2-18's).
//
// uninstall-daemon first retires the device's indexer designations, IndexerSet{retire} in each network that stands it,
// confirmed on /dev/tty, and stops, saying why, when a retire cannot land or a network's designations cannot be read,
// since a designation left standing lists a dead indexer (CORE-M2-09). --purge then logs every network out, each
// signing its SidecarRevoke{removed} first (CORE-M2-07), and stops with everything kept if one cannot; then the unit
// goes and, with --purge, <state>.
//
// A daemon that no unit runs, spawned by a ur or started by hand, goes on after the unit is gone. --purge ends it too
// (daemon.end) and waits until it has closed all it had open; one that doesn't end keeps the state.
//
// Before anything else --purge is refused while the URnetwork app runs the daemon in its own process, since the app would
// go on over a state that is gone, and a person whose cloud enclave waits for their yes is asked, since the daemon alone
// can finish it.
//
// A store indexer's store designation is no retire (owner decision 816; D-CORE-23; storage-daemon-migrate): it goes
// only with the store's move (§11.12), so uninstall-daemon asks for the move first, walking `ur storage migrate`'s
// wizard where a migration of it waits, and refuses until the move completes and the designation is gone. And --purge,
// which would delete a store this device holds, an island or the network store, first names each such store and its
// size, offers `ur storage export`, and deletes nothing until the person confirms the loss on /dev/tty; a no, or a
// network whose storage cannot be read, stops it with everything kept.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "install-daemon",
		usage:   "  ur install-daemon",
		summary: "run the instance's daemon from the OS at login",
		run:     runUrInstallDaemon,
	})
	registerUrCommand(&urCommand{
		name:    "uninstall-daemon",
		usage:   "  ur uninstall-daemon [--purge]",
		summary: "stop and remove the daemon's unit; --purge also logs out and deletes state",
		run:     runUrUninstallDaemon,
	})
}

func runUrInstallDaemon(ctx context.Context, cli *urCli, options docopt.Opts) error {
	env, err := cli.unitEnv()
	if err != nil {
		return err
	}
	executable, err := urHarnessExecutable()
	if err != nil {
		return err
	}
	// the unit holds the gateway's port while a grant stands (cmd_gateway_daemon.go)
	if err := installDaemonUnit(ctx, env, cli.unitRunner(cli), cli.instance, executable, urGatewayUnitPort(cli)); err != nil {
		return err
	}
	cli.printf("the daemon of instance %s runs from its unit\n", cli.instance)
	plan, err := cli.nativeHostPlan(env, executable)
	if err != nil {
		return err
	}
	if err := installNativeHostPlan(ctx, cli.unitRunner(cli), plan); err != nil {
		return err
	}
	if plan != nil {
		cli.printf("URnetwork's extension reaches it through ur native-host\n")
	}
	return nil
}

// The native host's manifests for this instance, nil when it is not the default instance or no extension id is
// configured (native_host_manifest.go).
func (self *urCli) nativeHostPlan(env *unitEnv, executable string) (*nativeHostPlan, error) {
	if self.instance != nativeHostInstance {
		return nil, nil
	}
	ids, err := self.nativeHostIds()
	if err != nil {
		return nil, err
	}
	stateDirectory, err := self.stateDirectory(self.instance)
	if err != nil {
		return nil, err
	}
	return nativeHostPlanFor(env, stateDirectory, self.instance, executable, ids)
}

func runUrUninstallDaemon(ctx context.Context, cli *urCli, options docopt.Opts) error {
	purge, _ := options.Bool("--purge")
	env, err := cli.unitEnv()
	if err != nil {
		return err
	}
	executable, err := urHarnessExecutable()
	if err != nil {
		return err
	}
	if purge {
		if err := refusePurgeInApp(ctx, cli); err != nil {
			return err
		}
	}
	enclaveLossConfirmed, err := confirmEnclaveLoss(ctx, cli)
	if err != nil {
		return err
	}
	if !enclaveLossConfirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := retireDaemonIndexer(ctx, cli); err != nil {
		return err
	}
	if purge {
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			return fmt.Errorf("uninstall stopped: %w", err)
		}
		// a store this device holds goes with its state: named, its export offered and its loss confirmed first
		lossConfirmed, err := confirmHeldStoresLoss(ctx, cli, status.Networks)
		if err != nil {
			return err
		}
		if !lossConfirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("sign instance %s out of every network, remove its clients and delete all of its state?", cli.instance))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		// every network signs out and its client goes first, while the daemon still runs; a failure keeps everything
		for _, network := range status.Networks {
			params := &urLogoutParams{Network: network.NetworkId.String(), DeleteStorage: true}
			// what a sign-out has yet to erase goes with the state
			if err := cli.callDaemon(ctx, urMethodLogout, params, true, nil); err != nil && !isNothingEnrolled(err) && !isUrErasePending(err) {
				return fmt.Errorf("uninstall stopped: network %s did not sign out: %w", network.NetworkId, err)
			}
		}
	}
	if err := uninstallDaemonUnit(ctx, env, cli.unitRunner(cli), cli.instance, executable); err != nil {
		return err
	}
	plan, err := cli.nativeHostPlan(env, executable)
	if err != nil {
		return err
	}
	if err := uninstallNativeHostPlan(ctx, cli.unitRunner(cli), plan); err != nil {
		return err
	}
	if purge {
		stateDirectory, err := cli.stateDirectory(cli.instance)
		if err != nil {
			return err
		}
		if err := endDaemonWithoutUnit(ctx, cli, stateDirectory); err != nil {
			return err
		}
		if err := os.RemoveAll(stateDirectory); err != nil {
			return err
		}
	}
	cli.printf("the daemon unit of instance %s is removed\n", cli.instance)
	return nil
}

// Waits until no daemon has the instance's lock, asking one that still answers to end: it has no unit that would.
func endDaemonWithoutUnit(ctx context.Context, cli *urCli, stateDirectory string) error {
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.CloseTimeout)
	defer cancel()
	isAsked := false
	for {
		held, err := sidecar.DaemonLockHeld(stateDirectory)
		if err != nil {
			return fmt.Errorf("whether a daemon still runs could not be read, so the state stays in %s: %w", stateDirectory, err)
		}
		if !held {
			return nil
		}
		if !isAsked {
			isAsked = askDaemonToEnd(waitCtx, cli) == nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("a daemon of instance %s still runs, so its state stays in %s: end it, then delete that folder", cli.instance, stateDirectory)
		case <-time.After(cli.settings.SpawnRetryInterval):
		}
	}
}

// Asks the daemon that answers now to end, and spawns none.
func askDaemonToEnd(ctx context.Context, cli *urCli) error {
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		return err
	}
	client, err := cli.dialDaemon(ctx, socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(ctx, urMethodDaemonEnd, nil, true, nil)
}

// daemon.end, which --purge sends to a daemon that no unit runs.
const urMethodDaemonEnd = "daemon.end"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urDaemonEndMethods)
}

// The method over a target that can end its daemon.
func urDaemonEndMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	ending, ok := target.(interface{ endDaemon() error })
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodDaemonEnd,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return nil, ending.endDaemon()
		},
	}}
}

// Ends the daemon for good: none is started in its place.
func (self *urDaemonNetwork) endDaemon() error {
	if self.inApp {
		return errUrPurgeInApp
	}
	self.endedForGood.Store(true)
	// closing ends the session that asks, so not before its answer
	go self.daemon.Close()
	return nil
}

// The app's own daemon has no unit to remove and ends only with the app.
var errUrPurgeInApp = errors.New("uninstall stopped, and nothing changed: the URnetwork app is open and uses this state. Quit the app, then run this again")

// An error while the URnetwork app runs the instance's daemon in its own process.
func refusePurgeInApp(ctx context.Context, cli *urCli) error {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return fmt.Errorf("uninstall stopped: %w", err)
	}
	if status.InApp {
		return errUrPurgeInApp
	}
	return nil
}

// What a daemon with networks knows of the enclaves made in the person's own cloud.
type urEnclaveTarget interface {
	endingLosesEnclave() bool
}

func (self *urDaemonNetwork) endingLosesEnclave() bool {
	return self.daemon != nil && self.daemon.EndingLosesEnclave()
}

// Asks before the daemon's end loses an enclave that only this process can finish (owner decision 1260); true where none is
// lost.
func confirmEnclaveLoss(ctx context.Context, cli *urCli) (bool, error) {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return false, fmt.Errorf("uninstall stopped: %w", err)
	}
	if !status.EndingLosesEnclave {
		return true, nil
	}
	return confirmOnTty(cli, "An enclave was made in your own cloud and waits for your yes. Stopping ur now loses it: it can't be finished then, and it may cost money until you delete it. Stop ur anyway?")
}

// Whether a logout found nothing to remove, which a purge goes on from.
func isNothingEnrolled(err error) bool {
	rpcErr, ok := err.(*sidecar.DaemonRpcError)
	return ok && rpcErr.Code == sidecar.DaemonRpcFailed && rpcErr.Message == sidecar.ErrSidecarNoIdentity.Error()
}

// The control methods uninstall-daemon reads and runs: the designations standing for this device, and their retirement,
// a Confirm method, since IndexerSet is signed only for a ur command confirmed on /dev/tty (§5.8, D-CORE-13).
const (
	urMethodIndexerDesignations = "indexer.designations"
	urMethodIndexerRetire       = "indexer.retire"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urIndexerMethods)
}

// What the indexer methods act on: a target hosting Sidecars.
type urIndexerTarget interface {
	// How many designations stand for this device across its networks, and why a network's cannot be read, if one's
	// cannot.
	indexerDesignations() (int, string)
	// Retires every designation standing for this device, as the person confirmed it.
	retireIndexers(ctx context.Context) (int, error)
}

// A target that also says which of its networks this device holds the store of under a store designation, which
// goes only with the store's move (D-CORE-23).
type urStoreIndexerTarget interface {
	// The networks, by id, whose store designation stands for this device on Community or a tier not known yet, and
	// why a network's cannot be read, if one's cannot.
	storeDesignations() ([]string, string)
}

// indexer.designations' reply.
type urIndexerDesignationsReply struct {
	Count int `json:"count"`
	// Why a network's designations cannot be read: none of them may be taken as none.
	Unknown string `json:"unknown,omitempty"`
	// The networks whose store this device holds under its store designation, by id.
	StoreNetworks []string `json:"store_networks,omitempty"`
}

// indexer.retire's reply.
type urIndexerRetireReply struct {
	Retired int `json:"retired"`
}

func (self *urDaemonNetwork) indexerDesignations() (int, string) {
	count := 0
	for _, network := range self.hosted() {
		designations, err := network.Sidecar.IndexerDesignations()
		if err != nil {
			return count, fmt.Sprintf("network %s: %s", network.NetworkId, err)
		}
		count += len(designations)
	}
	return count, ""
}

func (self *urDaemonNetwork) storeDesignations() ([]string, string) {
	networks := []string{}
	for _, network := range self.hosted() {
		holds, err := network.Sidecar.HoldsStoreDesignation()
		if err != nil {
			return networks, fmt.Sprintf("network %s: %s", network.NetworkId, err)
		}
		if holds {
			networks = append(networks, network.NetworkId.String())
		}
	}
	return networks, ""
}

func (self *urDaemonNetwork) retireIndexers(ctx context.Context) (int, error) {
	retired := 0
	for _, network := range self.hosted() {
		count, err := network.Sidecar.RetireIndexer(ctx)
		retired += count
		if err != nil {
			return retired, fmt.Errorf("network %s: %w", network.NetworkId, err)
		}
	}
	return retired, nil
}

// The indexer methods over target, when it hosts Sidecars.
func urIndexerMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	indexers, ok := target.(urIndexerTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodIndexerDesignations,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				count, unknown := indexers.indexerDesignations()
				reply := &urIndexerDesignationsReply{Count: count, Unknown: unknown}
				if stores, ok := indexers.(urStoreIndexerTarget); ok && unknown == "" {
					reply.StoreNetworks, reply.Unknown = stores.storeDesignations()
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodIndexerRetire,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				retired, err := indexers.retireIndexers(ctx)
				if err != nil {
					return nil, err
				}
				return &urIndexerRetireReply{Retired: retired}, nil
			},
		},
	}
}

// The designations standing for this device, read whole: an error where they cannot be, none taken as none.
func readDaemonIndexerDesignations(ctx context.Context, cli *urCli) (*urIndexerDesignationsReply, error) {
	designations := &urIndexerDesignationsReply{}
	if err := cli.callDaemon(ctx, urMethodIndexerDesignations, nil, false, designations); err != nil {
		return nil, fmt.Errorf("uninstall stopped: this device's indexer designations could not be read: %w", err)
	}
	if designations.Unknown != "" {
		return nil, fmt.Errorf("uninstall stopped: this device's indexer designations could not be read, and a designation left standing lists a dead indexer: %s", designations.Unknown)
	}
	return designations, nil
}

// Retires the device's indexer designations before its daemon's unit goes (CORE-M2-09), asking the person on
// /dev/tty when any stand. Stops, saying why, when they cannot be read or a retire does not land, and while a store
// designation stands (D-CORE-23): its store's move first, then the retire.
func retireDaemonIndexer(ctx context.Context, cli *urCli) error {
	designations, err := readDaemonIndexerDesignations(ctx, cli)
	if err != nil {
		return err
	}
	if 0 < len(designations.StoreNetworks) {
		if err := moveHeldStores(ctx, cli, designations.StoreNetworks); err != nil {
			return err
		}
		if designations, err = readDaemonIndexerDesignations(ctx, cli); err != nil {
			return err
		}
		if 0 < len(designations.StoreNetworks) {
			return fmt.Errorf("uninstall stopped: this device still holds the store of network %s, and uninstall-daemon waits until its move completes (D-CORE-23)",
				designations.StoreNetworks[0])
		}
	}
	if designations.Count == 0 {
		return nil
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("this device is an indexer under %d designation(s): retire them before its daemon goes?", designations.Count))
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("uninstall stopped: the indexer designations stand, and a designation left standing lists a dead indexer")
	}
	retired := &urIndexerRetireReply{}
	if err := cli.callDaemon(ctx, urMethodIndexerRetire, nil, true, retired); err != nil {
		return fmt.Errorf("uninstall stopped: the indexer designations did not retire: %w", err)
	}
	cli.printf("retired %d indexer designation(s)\n", retired.Retired)
	return nil
}

// Installs the instance's daemon unit when it is not installed, as `ur indexer add` asks (CORE-M2-09), so an indexer
// restarts at the user's login, or at boot under linger (owner decision 150). Reports whether it installed one. A
// unit that is there already is left as it is; Windows' task, which has no file to look for, installs again, which
// changes nothing.
func installDaemonUnitIfAbsent(ctx context.Context, cli *urCli) (bool, error) {
	env, err := cli.unitEnv()
	if err != nil {
		return false, err
	}
	executable, err := urHarnessExecutable()
	if err != nil {
		return false, err
	}
	gatewayPort := urGatewayUnitPort(cli)
	plan, err := unitPlanFor(env, cli.instance, executable, gatewayPort)
	if err != nil {
		return false, err
	}
	if plan.path != "" {
		if _, err := os.Stat(plan.path); err == nil {
			return false, nil
		}
	}
	if err := installDaemonUnit(ctx, env, cli.unitRunner(cli), cli.instance, executable, gatewayPort); err != nil {
		return false, err
	}
	return true, nil
}

// Asks for the move of each store this device holds under its store designation (D-CORE-23): where a migration of the
// network waits, the person's yes walks ur storage migrate's wizard; where none waits, or on a no, the uninstall stops,
// since an uninstall is never how a network's data goes.
func moveHeldStores(ctx context.Context, cli *urCli, networks []string) error {
	for _, network := range networks {
		wizard := &urStorageWizard{cli: cli, network: network}
		migrations, err := wizard.list(ctx)
		if err != nil {
			return fmt.Errorf("uninstall stopped: network %s's migrations could not be read: %w", network, err)
		}
		if !slices.ContainsFunc(migrations, urStorageMigrationOpen) {
			return fmt.Errorf("uninstall stopped: this device is network %s's store indexer and holds its store, which goes only with the store's move (D-CORE-23): designate its next holder, move it with ur storage migrate, then uninstall", network)
		}
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("this device holds network %s's store, which goes only with its move: move it now with ur storage migrate's wizard?", network))
		if err != nil {
			return err
		}
		if !confirmed {
			return fmt.Errorf("uninstall stopped: network %s's store stays on this device until its move completes (ur storage migrate)", network)
		}
		if err := wizard.run(ctx); err != nil {
			return fmt.Errorf("uninstall stopped: %w", err)
		}
	}
	return nil
}

// The store of network that this device holds with no other copy, in a sentence's words, and its size; "" for none, also
// where nothing is enrolled.
func heldStoreOf(ctx context.Context, cli *urCli, network string) (string, int64, error) {
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageStatus, &sidecar.DaemonStorageStatusParams{Network: network}, false, reply); err != nil {
		if isNothingEnrolled(err) {
			return "", 0, nil
		}
		return "", 0, err
	}
	if reply.Refusal != nil {
		return "", 0, urStorageRefusalError(reply.Refusal)
	}
	switch state := reply.Storage; {
	case state == nil || !state.HolderThis:
	case state.Mode == "island":
		return "its island", state.StoreBytes, nil
	case state.Mode == "network":
		return "the network's store", state.StoreBytes, nil
	}
	return "", 0, nil
}

// The stores this device holds, an island or the network store, which --purge would delete: each named with its size
// and its export offered, then the person's confirmation of the loss on /dev/tty, asked once for them all. True where
// none is held or the person confirmed; false for a no. An error, the purge stopping before anything is asked, where a
// network's storage cannot be read, since a store is never deleted unseen, or where others use it, since a sign-out
// takes no store of theirs (owner decision 1187; cmd_logout.go).
func confirmHeldStoresLoss(ctx context.Context, cli *urCli, networks []urNetworkStatus) (bool, error) {
	held := []string{}
	total := int64(0)
	left := &urStorageKeptReply{}
	if err := cli.callDaemon(ctx, urMethodStorageKept, struct{}{}, false, left); err != nil {
		return false, fmt.Errorf("uninstall stopped: the storage kept on this device could not be listed: %w", err)
	}
	if 0 < len(left.Kept) {
		return false, fmt.Errorf("uninstall stopped: this device keeps storage of network %s beside the one it uses, and it is never deleted unseen: delete it first with ur storage kept delete %s",
			left.Kept[0].NetworkId, urStorageKeptName(left.Kept[0]))
	}
	for _, network := range networks {
		what, byteCount, err := heldStoreOf(ctx, cli, network.NetworkId.String())
		if err != nil {
			return false, fmt.Errorf("uninstall stopped: network %s's storage could not be read, and a store this device holds is never deleted unseen: %w", network.NetworkId, err)
		}
		signOut := &sidecar.SidecarLogoutStorage{}
		err = cli.callDaemon(ctx, urMethodLogoutStorage, &urNetworkParams{Network: network.NetworkId.String()}, false, signOut)
		if isNothingEnrolled(err) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("uninstall stopped: network %s's storage could not be read, and a store this device holds is never deleted unseen: %w", network.NetworkId, err)
		}
		switch signOut.State {
		case sidecar.SidecarLogoutStorageShared:
			for _, line := range urLogoutSharedLines(signOut) {
				cli.printf("%s\n", line)
			}
			return false, fmt.Errorf("uninstall stopped: network %s: %w", network.NetworkId, sidecar.ErrSidecarLogoutStorageShared)
		case sidecar.SidecarLogoutStorageUnknown:
			return false, fmt.Errorf("uninstall stopped: network %s: %w", network.NetworkId, sidecar.ErrSidecarLogoutStorageUnknown)
		}
		if signOut.State == sidecar.SidecarLogoutStorageOwn && what == "" {
			// a store left here while the network's storage is elsewhere now
			cli.printf("network %s: this device still holds an older store of it, %s, with no other copy; --purge deletes it\n",
				network.NetworkId, urStorageSizeText(signOut.StoreByteCount))
			held = append(held, network.NetworkId.String())
			total += signOut.StoreByteCount
			continue
		}
		if what == "" {
			continue
		}
		cli.printf("network %s: this device holds %s, %s, with no other copy; --purge deletes it. To keep it, first run: ur storage export <dir> --network=%s\n",
			network.NetworkId, what, urStorageSizeText(byteCount), network.NetworkId)
		held = append(held, network.NetworkId.String())
		total += byteCount
	}
	if len(held) == 0 {
		return true, nil
	}
	return confirmOnTty(cli, fmt.Sprintf("Delete the %d store(s) this device holds, %s of the network's data, for good?", len(held), urStorageSizeText(total)))
}
