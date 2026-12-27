// ur connect --token (§5.6, R-CORE-9): enrolls the instance's sidecar from a §7 auth key, which the daemon spends in
// D-CORE-7's order (Sidecar.Enroll). The key is single use: once the enrollment spends it, it admits nothing, so the
// argv that carried it holds no live credential (S1). A pre-approved key's #<bundle> outlives that use, so it is taken
// from --token-file alone. --ephemeral needs an ephemeral daemon, which a connect that finds none spawns, and --replace
// takes restored state as this machine's (plan-CORE-cli-ui-missing #4). --token-file names a file holding the key
// instead, read once and removed, and no key in ur's environment enrolls anything (cmd_connect_cloud.go; QD-041).
//
// The same registration carries DESIGN-COMPUTE §15.1's connected-services forms (compute-plan-ur-connect-collision,
// QD-1381's option 1): one ur connect, its usages told apart by their arguments, the enrollment's unchanged. A
// service's form on a device that is not enrolled is refused naming ur connect --token (cmd_connections_connect.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur connect's forms: the enrollment's first, then §15.1's.
const urConnectUsage = "  ur connect (--token=<key> | --token-file=<path>) [--ephemeral] [--replace] [--network=<name>]\n" +
	"  ur connect <service> [--feature=<feature>...] [--label=<label>] [--network=<name>]\n" +
	"  ur connect <label> --add=<feature> [--network=<name>]\n" +
	"  ur connect <label> --here [--network=<name>]\n" +
	"  ur connect <label> --replace [--network=<name>]\n" +
	"  ur connect <label> --egress=<mode> [--network=<name>]\n" +
	"  ur connect --issuer=<url> --client-id=<id> --api-host=<host>... --scope=<scope>... [--label=<label>] [--network=<name>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "connect",
		usage:   urConnectUsage,
		summary: "enroll this device's sidecar with an auth key, or connect a service an agent's tools then call",
		run:     runUrConnect,
	})
}

// The form the arguments name: an enrollment where a key or its file is given, even empty, else a connected service's.
func runUrConnect(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if options["--token"] == nil && options["--token-file"] == nil {
		return runUrConnectService(ctx, cli, options)
	}
	token, _ := options.String("--token")
	tokenFile, _ := options.String("--token-file")
	authKey, err := urConnectAuthKey(token, tokenFile)
	if err != nil {
		return err
	}
	ephemeral, _ := options.Bool("--ephemeral")
	replace, _ := options.Bool("--replace")
	network, _ := options.String("--network")
	// no client declares provider egress until `ur proxy` or a public exit exists to set it (§20.8)
	enrolled, err := enrollThroughDaemon(ctx, cli, &urEnrollParams{
		AuthKey:   authKey,
		Ephemeral: ephemeral,
		Replace:   replace,
		Network:   network,
	})
	if err != nil && strings.Contains(err.Error(), errUrOtherMember.Error()) {
		// whose the key is shows only once api has counted it, and api does not say whether it works again
		return fmt.Errorf("%w; a key for one use is used up now, so make a new one after signing out", err)
	}
	if errors.Is(err, errUrTeamUnpaid) {
		// as for another person's
		return fmt.Errorf("%w. A key for one use is used up now, so make a new one once the plan is bought", err)
	}
	if err == nil && cli.stdoutIsTerminal() {
		// a person watches: whether the device waits to be let in, and what its person still needs. A script goes on at once
		printUrNoRecoveryCode(cli.stdout, &urNetworkStatus{Standing: showUrLoginStanding(ctx, cli, enrolled.NetworkId)})
	}
	return err
}

// Hands an auth key to the daemon to enroll with, spawning an ephemeral daemon for an ephemeral enrollment.
func enrollThroughDaemon(ctx context.Context, cli *urCli, params *urEnrollParams) (*urEnrollReply, error) {
	spawnArgs := []string{}
	if params.Ephemeral {
		spawnArgs = append(spawnArgs, "--ephemeral")
	}
	reply := &urEnrollReply{}
	if err := cli.callDaemon(ctx, urMethodEnroll, params, true, reply, spawnArgs...); err != nil {
		if rpcErr := (*sidecar.DaemonRpcError)(nil); errors.As(err, &rpcErr) {
			if rpcErr.Message == errUrNotInPreview.Error() {
				return nil, errUrNotInPreview
			}
			if rest, ok := strings.CutPrefix(rpcErr.Message, errUrAtLimit.Error()); ok {
				return nil, fmt.Errorf("%w%s", errUrAtLimit, rest)
			}
			// what follows it names a device to remove
			if rest, ok := strings.CutPrefix(rpcErr.Message, errUrTeamUnpaid.Error()); ok {
				return nil, fmt.Errorf("%w%s", errUrTeamUnpaid, rest)
			}
		}
		return nil, err
	}
	switch {
	case reply.NetworkId == nil:
		cli.printf("enrolled: generation %d\n", reply.Generation)
	case reply.Network == "":
		cli.printf("enrolled in network %s: generation %d\n", reply.NetworkId, reply.Generation)
	default:
		cli.printf("enrolled in network %q (%s): generation %d\n", reply.Network, reply.NetworkId, reply.Generation)
	}
	return reply, nil
}
