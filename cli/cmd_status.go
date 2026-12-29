// ur status (§5.4, §18.5): the release the daemon runs; each network's state, its reason and the bound client
// generation, a failed network among them (CORE-M6-01), which store wraps U, any store on this host holding a network
// credential (D-TRUST-3), and each local listener the LAN can reach, marked LAN-exposed (§22.5, D-TRUST-8); --stats adds
// SidecarStats' counters, which carry no requester, repo or query label (I-13). Each path a mirror journalled as ignored
// under a repo's prefix rules, and not yet repaired, is listed with its version, kind and signer (DESIGN-DETAILS 16.2.5,
// 16.2.8): the device's own plaintext, shown to its person and in no log. The daemon's reply never holds a token, a key
// or the pass, which its reply walk refuses (daemon_rpc.go). Then the update line and a daemon of another release
// (DESIGN-COMPUTE §45.10; cmd_update_status.go), and §18.9's host probes, the rung and any interception
// (cmd_status_hosts.go).

package cli

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "status",
		usage:   "  ur status [--stats]",
		summary: "the sidecar's state, its reason and its generation",
		run:     runUrStatus,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusPrefixMethods)
	urStatusSections = append(urStatusSections, printUrStatusPrefix)
}

// Why a device is not connected at its network's number of devices, and what helps, as status and login say it.
const urDeviceLimitHeld = "this device isn't connected: your network has as many devices connected as its plan allows. " +
	"Disconnect URnetwork on another device or change to a bigger plan. It stays signed in"

func runUrStatus(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.statusNeedsDoctor = false
	stats, _ := options.Bool("--stats")
	reply := &urStatusReply{}
	callErr := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{Stats: stats, IncludeClock: true}, false, reply)
	// Judge the clock on receipt, before other status sections make their own calls.
	updater := cli.updater()
	updater.host.apiTime = func(context.Context) (time.Time, bool) {
		if callErr != nil {
			return time.Time{}, false
		}
		return reply.updateClock(cli.instance).current(updater.settings.ApiTimeLife)
	}
	updateLines := updater.statusLines(ctx)
	if callErr == nil {
		if reply.Version != "" && reply.Version != sidecar.Version {
			cli.statusNeedsDoctor = true
		}
		networks := []string{}
		for _, network := range reply.Networks {
			networks = append(networks, network.NetworkId.String())
		}
		for i, kept := range urKeptCounts(ctx, cli, networks) {
			reply.Networks[i].kept = &kept
		}
		printUrStatus(cli, reply)
		for _, section := range urStatusSections {
			section(ctx, cli)
		}
	}
	// DESIGN-COMPUTE §45.10's update line from the person's update state, and a daemon of another release named in place
	// of its status (cmd_update_status.go)
	unanswered := callErr != nil
	callErr = updater.printStatus(callErr, updateLines)
	// §18.9's probes run whether or not a daemon answered, since a host out of reach is often why none did
	list, err := cli.hostList()
	if err != nil {
		cli.printf("hosts:      not probed: %s\n", err)
	} else {
		report := cli.reportHosts(ctx, list)
		printUrHostReport(cli, report)
		if len(urDoctorHostFailures(report)) > 0 {
			cli.statusNeedsDoctor = true
		}
	}
	// a daemon of another release is no error of status's own, and doctor restarts it (§38.17)
	if unanswered || err != nil || cli.statusNeedsDoctor {
		cli.printf("ur doctor checks this computer's setup and fixes what it can\n")
	}
	return callErr
}

// The reply, as a person reads it.
func printUrStatus(cli *urCli, reply *urStatusReply) {
	out := cli.printed()
	fmt.Fprintf(out, "instance:   %s\n", reply.Instance)
	if reply.Version != "" {
		fmt.Fprintf(out, "version:    %s\n", urReleaseName(reply.Version))
	}
	if reply.NoSidecar != "" {
		fmt.Fprintf(out, "sidecar:    none: %s\n", reply.NoSidecar)
	} else {
		state := reply.State
		if reply.Reason != "" {
			state += " (" + reply.Reason + ")"
		}
		fmt.Fprintf(out, "state:      %s\n", state)
		fmt.Fprintf(out, "generation: %d\n", reply.Generation)
	}
	for _, network := range reply.Networks {
		state := network.State
		if network.Reason != "" {
			state += " (" + network.Reason + ")"
		}
		fmt.Fprintf(out, "network:    %s  %s, generation %d\n", network.NetworkId, state, network.Generation)
		switch {
		case network.LostPassOpens:
			fmt.Fprintln(out, "  keys:     this computer lost its keys: ur unlock opens it with the pass you had then, or ur keychain recover with your recovery code")
		case network.Reason == string(sidecar.SidecarReasonKeystoreLost):
			fmt.Fprintln(out, "  keys:     this computer lost its keys: ur keychain recover with your recovery code, or ur keychain start-over without it")
		case 0 < len(network.KeptDevices):
			fmt.Fprintln(out, "  keys:     this computer started over here: ur keychain start-over --undo takes it back until another device lets it in")
		}
		if network.DeviceLimitRetryMs != 0 {
			fmt.Fprintf(out, "  devices:  %s, and tries again by itself at %s\n",
				urDeviceLimitHeld, time.UnixMilli(network.DeviceLimitRetryMs).Format("15:04"))
		}
		if network.UpdateRequired {
			fmt.Fprintf(out, "  version:  %s: %s\n", urNewerVersionNeeds, cli.newerVersionWay(reply))
		}
		printUrNetworkConfig(cli, &network)
		printUrNetworkWitness(out, &network)
		printUrNetworkRole(out, &network)
		printUrNetworkStanding(out, &network)
		printUrNoRecoveryCode(out, &network)
		printUrNetworkRemovals(out, &network)
		if network.kept != nil {
			if line := network.kept.line(); line != "" {
				fmt.Fprintf(out, "  unsaved:  %s\n", line)
			}
		}
		printUrNetworkSecureUpdate(cli, &network)
		printUrNetworkHeadCheck(cli, &network)
		printUrNetworkRecordHolds(cli, &network)
		printUrNetworkIndexShare(cli, &network)
	}
	for _, listener := range reply.LocalListeners {
		exposure := "loopback only"
		if listener.LanExposed {
			exposure = "LAN-exposed"
		}
		fmt.Fprintf(out, "listening:  %s on %s (%s)\n", listener.Service, strings.Join(listener.Addresses, ", "), exposure)
	}
	if 0 < reply.Sockets || 0 < reply.LiveShares {
		// a share is served only while this daemon runs (§9.9), so the person learns why it stays up
		fmt.Fprintf(out, "sockets:    %d held, %d live shares; the daemon stays up while any is\n", reply.Sockets, reply.LiveShares)
	}
	keyStore := reply.KeyStore
	if keyStore == string(osKeyStoreKeyFile) {
		keyStore += " (warning: a 0600 key file wraps the unlock key, which any process of this user can read)"
	}
	if keyStore == string(osKeyStoreUnavailable) {
		keyStore += " (which store holds the unlock key cannot be read: the daemon's log says why)"
	}
	fmt.Fprintf(out, "key store:  %s\n", keyStore)
	if line := osKeyStoreWaitLine(osKeyStoreKind(reply.KeyStore), osKeyStoreWait(reply.KeyStoreWait), reply.PassOpens); line != "" {
		fmt.Fprintf(out, "locked:     %s\n", line)
	}
	if reply.ClockSkew != nil {
		// the clock named as the cause, in the apps' approved words (DESIGN-MCP.md §51.27)
		for _, message := range sidecar.DeviceClockMessages(*reply.ClockSkew, runtime.GOOS) {
			fmt.Fprintf(out, "clock:      %s\n", message)
		}
	}
	for _, store := range reply.CredentialStores {
		fmt.Fprintf(out, "warning:    %s\n", store.Advice)
	}
	if 0 < len(reply.CredentialStores) {
		fmt.Fprintf(out, "            Until then this computer can't be added to a network.\n")
	}
	if reply.Stats != nil {
		printUrStats(cli, reply.Stats)
	}
}

// The search index's share of a network's storage, under its network line, apart from content (D-QUOTA-10): nothing
// before the Sidecar read one.
func printUrNetworkIndexShare(cli *urCli, network *urNetworkStatus) {
	share := network.IndexShare
	if share == nil {
		return
	}
	line := fmt.Sprintf("  index:    %d bytes in %d files across %d repos", share.ByteCount, share.FileCount, share.RepoCount)
	if 0 < share.UnreadRepoCount {
		line += fmt.Sprintf(", %d of them unread", share.UnreadRepoCount)
	}
	cli.printf("%s, read %s\n", line, share.ReadAt.UTC().Format(time.RFC3339))
}

// Core's raised secure floor past this release (§6.4), under the network line: what the person does about it, and
// nothing while none is asserted.
func printUrNetworkSecureUpdate(cli *urCli, network *urNetworkStatus) {
	if network.SecureUpdateDue {
		fmt.Fprintf(cli.stdout, "  update:   URnetwork asks for a newer ur than this one, for security; run ur update\n")
	}
}

// Why new content waits on the comparison with the network's other devices, under the network line (§6.4), each with what
// ends it. What the comparison found beside is printUrNetworkWitness's and printUrNetworkRemovals's.
func printUrNetworkHeadCheck(cli *urCli, network *urNetworkStatus) {
	out := cli.stdout
	at := func(ms int64) string {
		return time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	for _, stop := range network.SealStops {
		reason := "this device cannot check the network with its others"
		switch stop.Cause {
		case sidecar.HeadStopFork:
			reason = "this device was shown two versions of the network that disagree; if one came from a device you do not trust, ur devices revoke ends the wait"
		case sidecar.HeadStopWithheld:
			reason = "another device holds entries of the network's log that this one was not given; it goes on once they come"
		case sidecar.HeadStopUnwitnessed:
			reason = "no other device has confirmed what this one holds since then; open another device of the network"
		}
		fmt.Fprintf(out, "  waiting:  new content for others, held back since %s: %s\n", at(stop.SinceMs), reason)
	}
}

// What keeps this device's record entries back, under the network line, so a request whose card shows nowhere has its
// reason here: nothing while they go.
func printUrNetworkRecordHolds(cli *urCli, network *urNetworkStatus) {
	for _, hold := range network.RecordHolds {
		cli.printf("  record:   %s\n", hold.String())
	}
}

// A network's config follower, under its network line: the log position it stands at, what it waits for, or why it
// refused, which is why nothing on the network is admitted.
func printUrNetworkConfig(cli *urCli, network *urNetworkStatus) {
	switch {
	case network.Config == "":
		cli.printf("  config:   not followed, so nothing on the network is admitted\n")
	case network.ConfigChecking != nil:
		cli.printf("  config:   checking the network's log on this device: %d of %d entries; nothing on the network is admitted before\n",
			network.ConfigChecking.Done, network.ConfigChecking.Total)
	case network.ConfigHeldAt != 0:
		cli.printf("  config:   held at position %d: the network turned on %s, which this ur does not know, so it signs and approves nothing here; run ur update\n",
			network.ConfigHeldAt, network.ConfigLacks)
	case network.RecoveryRefusedAt != 0:
		recovered := "what it changed is undone"
		if network.RecoveredSidecarId != nil {
			recovered = fmt.Sprintf("device %s is revoked as compromised; ur approve lists it", *network.RecoveredSidecarId)
		}
		cli.printf("  config:   stopped before position %d: a recovery you vetoed, or another admin did, took effect there, and this device follows the network no further until %s\n",
			network.RecoveryRefusedAt, recovered)
	case network.Config == string(sidecar.SidecarConfigFollowerStanding):
		cli.printf("  config:   followed, at position %d\n", network.ConfigPin)
	case network.ConfigReason != "":
		cli.printf("  config:   %s: %s\n", network.Config, network.ConfigReason)
	default:
		cli.printf("  config:   %s\n", network.Config)
	}
	if network.ApproveSafetyNumber != "" {
		cli.printf("  approval: %s\n", urApproveOwnDeviceNotice(network.ApproveSafetyNumber))
	}
	if network.SocketKeyOverdueSinceMs != 0 {
		cli.printf("  key:      %s\n", sidecar.SocketKeyOverdueNotice(time.UnixMilli(network.SocketKeyOverdueSinceMs)))
	}
}

// --stats' counters.
func printUrStats(cli *urCli, stats *sidecar.SidecarStats) {
	out := cli.printed()
	fmt.Fprintf(out, "generations started: %d\n", stats.GenerationCount)
	fmt.Fprintf(out, "core hints:          %d\n", stats.CoreHintCount)
	for _, component := range stats.Components {
		fmt.Fprintf(out, "component %s: queued %d, ran %d, dropped %d (%d bytes), panics %d\n", component.Name,
			component.QueuedCount, component.RanCount, component.DroppedCount, component.DroppedByteCount, component.PanicCount)
	}
	subprotocol := stats.Subprotocol
	fmt.Fprintf(out, "subprotocol: queued %d, dispatched %d, refused %d by identity, %d by policy, %d at a full queue, replies %d sent, %d dropped\n",
		subprotocol.QueuedCount, subprotocol.DispatchedCount, subprotocol.IdentityRefusedCount, subprotocol.InboundRefusedCount,
		subprotocol.QueueFullCount, subprotocol.ReplySentCount, subprotocol.ReplyDroppedCount)
}

// The control method `ur status` reads the prefix rules' journal by (DESIGN-DETAILS 16.2.5, 16.2.8; EVS1-M6-05).
const urMethodStatusPrefix = "status.prefix"

// status.prefix's reply: a line per journalled path, each hosted network's.
type urStatusPrefixReply struct {
	Lines []string `json:"lines,omitempty"`
	// The repos the lines name, which ur doctor names with their repair.
	Repos []*urStatusPrefixRepo `json:"repos,omitempty"`
}

// One repo's paths waiting for their repair.
type urStatusPrefixRepo struct {
	RepoId    sidecar.Id `json:"repo_id"`
	PathCount int        `json:"path_count"`
}

// The units' repos, each once, in the units' order, with how many of its paths wait.
func urStatusPrefixRepos(units []*sidecar.EvsPrefixIgnored) []*urStatusPrefixRepo {
	repos := []*urStatusPrefixRepo{}
	counted := map[sidecar.Id]map[string]bool{}
	for _, unit := range units {
		if counted[unit.RepoId] == nil {
			counted[unit.RepoId] = map[string]bool{}
			repos = append(repos, &urStatusPrefixRepo{RepoId: unit.RepoId})
		}
		counted[unit.RepoId][unit.RefId.String()+" "+unit.Path] = true
	}
	for _, repo := range repos {
		repo.PathCount = len(counted[repo.RepoId])
	}
	return repos
}

// The journal's lines: every ignored event a mirror journalled and no repair has settled, oldest first. A path is this
// device's own plaintext, which `ur status` shows its user and no log takes (I-13).
func urStatusPrefixLines(units []*sidecar.EvsPrefixIgnored) []string {
	lines := []string{}
	for _, unit := range units {
		path := unit.Path
		if !unit.Named {
			path = "a path this device's mirror holds no name for"
		}
		lines = append(lines, fmt.Sprintf("prefix:     repo %s ref %s %s: version %d (%s) ignored, signed by %s; waits for its repair",
			unit.RepoId, unit.RefId, path, unit.Version, unit.Kind, unit.SignerSidecarId))
	}
	return lines
}

// The journal method over target, when it hosts Sidecars: each hosted network's evs client's journal, a network with
// no evs client passed over.
func urStatusPrefixMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodStatusPrefix,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			reply := &urStatusPrefixReply{}
			if urDaemonEvsClient == nil {
				return reply, nil
			}
			for _, network := range hosting.hosted() {
				client, err := urDaemonEvsClient(network.Sidecar)
				if err != nil {
					continue
				}
				units, err := client.PrefixIgnored(nil)
				if err != nil {
					reply.Lines = append(reply.Lines, fmt.Sprintf("prefix:     network %s: the journal does not read: %s", network.NetworkId, err))
					continue
				}
				reply.Lines = append(reply.Lines, urStatusPrefixLines(units)...)
				reply.Repos = append(reply.Repos, urStatusPrefixRepos(units)...)
			}
			return reply, nil
		},
	}}
}

// The journal's lines, after status's own; nothing for a daemon that does not answer, or holds nothing.
func printUrStatusPrefix(ctx context.Context, cli *urCli) {
	reply := &urStatusPrefixReply{}
	if err := cli.callDaemon(ctx, urMethodStatusPrefix, struct{}{}, false, reply); err != nil {
		return
	}
	for _, line := range reply.Lines {
		cli.printf("%s\n", line)
	}
}
