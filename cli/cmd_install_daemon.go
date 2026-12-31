// ur install-daemon and ur uninstall-daemon (§5.8, R-CORE-6): the instance's daemon as a unit of the OS's service
// manager, as the user, never idling out (unit.go), and for the default instance the native host's manifests, which
// let URnetwork's extension reach it (native_host_manifest.go). `ur indexer add` installs the unit if absent through
// installDaemonUnitIfAbsent (CORE-M2-09; the command is TEAM-M2-18's).
//
// uninstall-daemon first retires the device's indexer designations, IndexerSet{retire} in each network that stands it,
// confirmed on /dev/tty, and stops, saying why, when a retire cannot land or a network's designations cannot be read,
// since a designation left standing lists a dead indexer (CORE-M2-09). --purge then logs every network out, each
// signing its SidecarRevoke{removed} first (CORE-M2-07), and stops with everything kept if one cannot; then the unit
// goes and, with --purge, the daemon that a ur spawned ends too, and then ur's item in the system's key store and
// <state> go, under the instance's lock.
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
//
// The working copies of repositories that scripts made (script_files_copy.go) are in the state too, and one can hold
// commits, stashes, changes and files of this device that are nowhere else. --purge names each such copy and stops before
// it asks or removes anything, and once more before it deletes the state, for what came meanwhile. It goes on only with
// --delete-working-copies.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
		usage:   "  ur uninstall-daemon [--purge [--delete-working-copies]]",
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
	deleteCopies, _ := options.Bool("--delete-working-copies")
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
		stateDirectory, err := cli.stateDirectory(cli.instance)
		if err != nil {
			return err
		}
		if err := refuseWorkingCopiesLoss(ctx, cli, stateDirectory, deleteCopies); err != nil {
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
	ended, err := endDaemonDuties(ctx, cli, purge)
	if err != nil {
		return err
	}
	// what a no to a later question leaves
	unchanged := "nothing changed\n"
	if ended {
		unchanged = "nothing else changed\n"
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
			cli.printf("%s", unchanged)
			return nil
		}
		// an agent's wallet too: the daemon knows nothing of it, so no sign-out names its network
		stateDirectory, err := cli.stateDirectory(cli.instance)
		if err != nil {
			return err
		}
		if lossConfirmed, err = confirmUrAgentWalletLoss(cli, stateDirectory); err != nil {
			return err
		}
		if !lossConfirmed {
			cli.printf("%s", unchanged)
			return nil
		}
		// what each sign-out loses beside the stores, as ur logout names it
		reviews := map[sidecar.Id]*urLogoutReviewReply{}
		for _, network := range status.Networks {
			review, err := reviewUrLogout(ctx, cli, network.NetworkId.String())
			if err != nil {
				return fmt.Errorf("uninstall stopped: what signing out of network %s loses could not be read: %w", network.NetworkId, err)
			}
			if review.loses() {
				cli.printf("network %s:\n", network.NetworkId)
				review.print(cli.printed(), network.NetworkId.String())
			}
			reviews[network.NetworkId] = review
		}
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("sign instance %s out of every network, remove its clients and delete all of its state?", cli.instance))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("%s", unchanged)
			return nil
		}
		// every network signs out and its client goes first, while the daemon still runs; a failure keeps everything
		for _, network := range status.Networks {
			params := &urLogoutParams{Network: network.NetworkId.String(), DeleteStorage: true}
			_, err := signOutUrNetwork(ctx, cli, params, reviews[network.NetworkId], func(*urLogoutReviewReply) (bool, error) {
				return false, sidecar.ErrSidecarLogoutReviewStale
			})
			// what a sign-out has yet to erase goes with the state
			if err != nil && !isNothingEnrolled(err) && !isUrErasePending(err) {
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
		// a daemon a ur spawned runs from no unit, and one whose unit has gone may still close: neither may write a state
		// that is being deleted, or go on without one
		lock, err := cli.lockStateOnceFree(ctx, stateDirectory)
		if err != nil {
			return fmt.Errorf("uninstall stopped: a daemon of instance %s still runs, so its state stays in %s: end its process, then run this again (%w)", cli.instance, stateDirectory, err)
		}
		if lock != nil {
			// no daemon runs now, so no script changes a copy after this
			if err := refuseWorkingCopiesLoss(ctx, cli, stateDirectory, deleteCopies); err != nil {
				lock.Close()
				return err
			}
			if err := deleteKeyStoreItems(cli, stateDirectory); err != nil {
				lock.Close()
				return err
			}
			if err := sidecar.RemoveDaemonState(stateDirectory, lock); err != nil {
				return fmt.Errorf("uninstall stopped: %w", err)
			}
		}
	}
	cli.printf("the daemon unit of instance %s is removed\n", cli.instance)
	return nil
}

// The daemon's end (daemon_once_free.go) over target. For good, as --purge asks for it, it is the person's own confirmed
// act, no daemon is started in its place, and the one that the URnetwork app runs refuses it. A unit's daemon asks an
// auto-spawned one to hand over with nobody there to confirm it.
func urDaemonEndOver(daemon *sidecar.Daemon, target urDaemonTarget) *sidecar.DaemonMethod {
	method := urDaemonEndMethod(daemon, target)
	end := method.Handler
	method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		params := &sidecar.DaemonEndParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, errors.New("the daemon's end takes hand_over alone")
		}
		if !params.HandOver {
			if !call.Confirmed {
				return nil, errUrDaemonEndUnconfirmed
			}
			if ending, ok := target.(interface{ endsForGood() error }); ok {
				if err := ending.endsForGood(); err != nil {
					return nil, err
				}
			}
		}
		return end(ctx, call)
	}
	return method
}

var errUrDaemonEndUnconfirmed = errors.New("ending the daemon takes the person's confirmation")

// Notes that the daemon ends for good: none is started in its place.
func (self *urDaemonNetwork) endsForGood() error {
	if self.inApp {
		return errUrPurgeInApp
	}
	self.endedForGood.Store(true)
	return nil
}

// Ends the daemon for good.
func (self *urDaemonNetwork) endDaemon() error {
	if err := self.endsForGood(); err != nil {
		return err
	}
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

// Deletes ur's items from the system's key store, the instance's unlock key and its agent's wallet key, while the state
// that names them is still there. The daemon has stopped and signed out by then; a store that is locked or fails keeps
// the state, so running it again finishes.
func deleteKeyStoreItems(cli *urCli, stateDirectory string) error {
	backend, err := sidecar.NewSidecarOsBackend(stateDirectory)
	if err != nil {
		return err
	}
	names, err := sidecar.SidecarUnlockItemNames(backend, sidecar.DefaultSidecarSettings().KeychainSettings)
	if err != nil {
		// a state too broken to name its items is no reason to keep it: an item without its state opens nothing
		cli.printf("ur's item in the system's key store could not be found from its state: %s\n", err)
	}
	// one that does not read was named to the person, who confirmed its loss
	if wallet, err := readUrAgentWallet(urAgentFiles(stateDirectory)); err == nil && wallet != nil && wallet.KeyStoreItem != "" {
		names = append(names, wallet.KeyStoreItem)
	}
	if len(names) == 0 {
		return nil
	}
	store, err := cli.systemKeyStore(stateDirectory)
	if err != nil {
		return fmt.Errorf("uninstall stopped: the system's key store did not open, and %s is kept until ur's item in it is deleted: %w", stateDirectory, err)
	}
	if store == nil {
		return nil
	}
	for _, name := range names {
		status := store.DeleteSecret(name)
		if status == sidecar.SidecarKeyStoreOk || status == sidecar.SidecarKeyStoreAbsent {
			continue
		}
		if stander, ok := store.(osKeyStoreStander); ok {
			if _, wait := stander.standing(); wait == osKeyStoreWaitUnreached {
				cli.printf("your desktop's keyring can't be reached from here, so ur's item stays in it, where it opens nothing without this state\n")
				return nil
			}
		}
		return fmt.Errorf("uninstall stopped: ur's item in the system's key store was not deleted, %v, and %s is kept: unlock the key store and run it again", status, stateDirectory)
	}
	return nil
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

// Ends what others rely on this device for before its daemon's unit goes, after one question on /dev/tty where it does
// anything: its appointments as an enclave's keeper (cmd_install_daemon_keeper.go), and its indexer designations
// (CORE-M2-09). Stops, saying why, when the designations cannot be read or a retire does not land, and while a store
// designation stands (D-CORE-23): its store's move first, then the retire. An appointment that cannot end now stops
// nothing. Reports whether the person confirmed anything.
func endDaemonDuties(ctx context.Context, cli *urCli, purge bool) (bool, error) {
	designations, err := readDaemonIndexerDesignations(ctx, cli)
	if err != nil {
		return false, err
	}
	if 0 < len(designations.StoreNetworks) {
		if err := moveHeldStores(ctx, cli, designations.StoreNetworks); err != nil {
			return false, err
		}
		if designations, err = readDaemonIndexerDesignations(ctx, cli); err != nil {
			return false, err
		}
		if 0 < len(designations.StoreNetworks) {
			return false, fmt.Errorf("uninstall stopped: this device still holds the store of network %s, and uninstall-daemon waits until its move is done",
				designations.StoreNetworks[0])
		}
	}
	kept, err := readDaemonEnclavesKept(ctx, cli)
	if err != nil {
		return false, err
	}
	if designations.Count == 0 && len(kept) == 0 {
		return false, nil
	}
	question := fmt.Sprintf("this device is an indexer under %d designation(s): retire them before its daemon goes?", designations.Count)
	switch {
	case designations.Count == 0:
		question = "End its keeping and remove its daemon?"
	case 0 < len(kept):
		question = fmt.Sprintf("It is an indexer under %d designation(s) too. Retire them, end its keeping and remove its daemon?", designations.Count)
	}
	question = urEnclavesKeptText(kept, "once its daemon is gone nothing here watches it") + question
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return false, err
	}
	if !confirmed && designations.Count == 0 {
		return false, fmt.Errorf("uninstall stopped: this computer goes on keeping %s", urEnclaveKeptNames(kept))
	}
	if !confirmed {
		return false, errors.New("uninstall stopped: the indexer designations stand, and a designation left standing lists a dead indexer")
	}
	if err := endDaemonEnclavesKept(ctx, cli, kept, purge); err != nil {
		return false, err
	}
	if designations.Count == 0 {
		return true, nil
	}
	retired := &urIndexerRetireReply{}
	if err := cli.callDaemon(ctx, urMethodIndexerRetire, nil, true, retired); err != nil {
		return false, fmt.Errorf("uninstall stopped: the indexer designations did not retire: %w", err)
	}
	cli.printf("retired %d indexer designation(s)\n", retired.Retired)
	return true, nil
}

// Whether the instance's daemon unit is installed, running or not. An error where that can't be told, which is no
// answer.
func daemonUnitInstalled(ctx context.Context, cli *urCli) (bool, error) {
	env, err := cli.unitEnv()
	if err != nil {
		return false, err
	}
	executable, err := urHarnessExecutable()
	if err != nil {
		return false, err
	}
	for _, env := range env.places() {
		plan, err := unitPlanFor(env, cli.instance, executable, 0)
		if err != nil {
			return false, err
		}
		if plan.path == "" {
			err := cli.unitRunner(cli)(ctx, plan.installed[0], plan.installed[1:]...)
			var exit interface{ ExitCode() int }
			if errors.As(err, &exit) && slices.Contains(unitTaskAbsent, uint32(exit.ExitCode())) {
				return false, nil
			}
			return err == nil, err
		}
		if _, err := os.Stat(plan.path); !errors.Is(err, fs.ErrNotExist) {
			return err == nil, err
		}
	}
	return false, nil
}

// Installs the instance's daemon unit when it is not installed, as `ur indexer add` asks (CORE-M2-09), so an indexer
// restarts at the user's login, or at boot under linger (owner decision 150). Reports whether it installed one. A
// unit that is there already, in any place daemonUnitInstalled looks in, is left as it is; Windows' task, which has no
// file to look for, installs again, which changes nothing.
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
	for _, place := range env.places() {
		plan, err := unitPlanFor(place, cli.instance, executable, gatewayPort)
		if err != nil {
			return false, err
		}
		if plan.path == "" {
			continue
		}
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
			return fmt.Errorf("uninstall stopped: this device is network %s's store indexer and holds its store, which goes only with the store's move: designate its next holder, move it with ur storage migrate, then uninstall", network)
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

// A store of its own that a device still holds beside the one it uses now, with something in it that did not move.
type urUnmovedStore struct {
	// the bytes on this disk that would go with the state
	byteCount int64
	// what moves the rest, for the person to run; "" where no command does
	keep string
}

// The store of its own that this device still holds beside the one it uses now, as an island after ur storage join until
// every repo of it has moved (§11.13.1): nil where nothing of it is left that somebody would miss. The list of what each
// device listens on and the settings, which each store keeps of its own, stay behind every join and are no such thing.
func unmovedStore(ctx context.Context, cli *urCli, network *urNetworkStatus) (*urUnmovedStore, error) {
	wizard := &urStorageWizard{cli: cli, network: network.NetworkId.String()}
	migrations, err := wizard.list(ctx)
	if err != nil {
		return nil, err
	}
	freed := map[sidecar.Id]bool{}
	for _, migration := range migrations {
		for _, repo := range migration.Repos {
			freed[repo.RepoId] = freed[repo.RepoId] || repo.Step == string(sidecar.SidecarMigrationStepFreed)
		}
	}
	store := &urUnmovedStore{}
	unmoved := false
	for _, migration := range migrations {
		if migration.Holder != nil || migration.Source.HolderId == nil || network.SidecarId == nil || *migration.Source.HolderId != *network.SidecarId {
			continue
		}
		if urStorageMigrationOpen(migration) {
			unmoved, store.keep = true, "ur storage migrate"
			break
		}
		unmoved = unmoved || slices.ContainsFunc(migration.Repos, func(repo *sidecar.DaemonStorageMigrationRepo) bool {
			return !freed[repo.RepoId] && sidecar.SidecarMigrationKindKeepsBar(protocol.RepoKind(protocol.RepoKind_value[repo.Kind]))
		})
	}
	if !unmoved {
		return nil, nil
	}
	if store.keep == "" {
		if store.keep, err = unmovedStoreJoin(ctx, cli, network); err != nil {
			return nil, err
		}
	}
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return nil, err
	}
	// store/<network_id>/, and store/<network_id>-<g8>/ beside it while a store moves (sidecar.StorageStoreDirectoryName)
	stores, current := filepath.Join(stateDirectory, "store"), sidecar.StorageStoreDirectoryName(network.NetworkId, nil)
	err = filepath.WalkDir(stores, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			// the daemon runs, and removes a file of its own as it goes
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); filepath.Dir(path) == stores && name != current && !strings.HasPrefix(name, current+"-") {
				return fs.SkipDir
			}
			return nil
		}
		if info, err := entry.Info(); err == nil {
			store.byteCount += info.Size()
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	return store, err
}

// The command that brings again what an ended move left on this device: ur storage join, where this device's join is what
// left it there, and "" for a move that nobody can take further. ur storage migrate goes on only with one that hasn't ended.
func unmovedStoreJoin(ctx context.Context, cli *urCli, network *urNetworkStatus) (string, error) {
	page, err := newUrStorageBring(cli, network.NetworkId.String()).page(ctx)
	if rpcErr := (*sidecar.DaemonRpcError)(nil); errors.As(err, &rpcErr) && rpcErr.Code == urDaemonRpcMethodNotFound {
		// an older daemon has no such page
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if page.Stage == sidecar.StorageJoinPageDone && page.SomeStays {
		return "ur storage join", nil
	}
	return "", nil
}

// Names the working copies of repositories in the state that hold work that is nowhere else, and refuses the purge that would
// delete them, unless isAsked says that they may go. Nothing is asked: a yes to a question about the whole state isn't one to
// the loss of a commit.
func refuseWorkingCopiesLoss(ctx context.Context, cli *urCli, stateDirectory string, isAsked bool) error {
	if isAsked {
		return nil
	}
	copies, err := sidecar.ScriptCopiesAlone(ctx, stateDirectory)
	if err != nil {
		return fmt.Errorf("uninstall stopped: the working copies of repositories in %s could not be read: %w", stateDirectory, err)
	}
	if len(copies) == 0 {
		return nil
	}
	for _, copied := range copies {
		cli.printf("%s holds what is nowhere else: %s\n", copied.Directory, strings.Join(copied.Held, ", "))
	}
	what, them := "a working copy that holds", "it"
	if 1 < len(copies) {
		what, them = fmt.Sprintf("%d working copies that hold", len(copies)), "them"
	}
	return fmt.Errorf("uninstall stopped: --purge would delete %s work that is nowhere else. Push it or copy it out first. To delete %s too: ur --instance=%s uninstall-daemon --purge --delete-working-copies", what, them, cli.instance)
}

// The stores this device holds, an island or the network store, which --purge would delete: each named with its size
// and its export offered, then the person's confirmation of the loss on /dev/tty, asked once for them all; a store it
// used before it joined another's, and has not moved whole, is one of them, its move offered. True where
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
			if signOut.Moving {
				return false, fmt.Errorf("uninstall stopped: network %s: %w", network.NetworkId, errUrLogoutMoving)
			}
			return false, fmt.Errorf("uninstall stopped: network %s: %w", network.NetworkId, sidecar.ErrSidecarLogoutStorageUnknown)
		}
		if signOut.Removed {
			for _, line := range urLogoutRemovedLines(signOut) {
				cli.printf("%s\n", line)
			}
		}
		if what == "" {
			// a store it held before it joined the one it uses now stays here until its move
			unmoved, err := unmovedStore(ctx, cli, &network)
			if isNothingEnrolled(err) {
				continue
			}
			if err != nil {
				return false, fmt.Errorf("uninstall stopped: network %s's migrations could not be read, and a store this device holds is never deleted unseen: %w", network.NetworkId, err)
			}
			if unmoved != nil {
				way := ""
				if unmoved.keep != "" {
					way = fmt.Sprintf(". To keep it, first run: %s --network=%s", unmoved.keep, network.NetworkId)
				}
				cli.printf("network %s: this device still holds the store it used before, %s, which has not moved whole; --purge deletes it%s\n",
					network.NetworkId, urStorageSizeText(unmoved.byteCount), way)
				held = append(held, network.NetworkId.String())
				total += unmoved.byteCount
				continue
			}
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
