// `ur status`'s git-lfs prune lines (§11.11's prune row): for each hosted network, each repo mounted on this device that
// keeps git-lfs objects, with its last daily prune in counts and bytes, a refusal since with its reason, and when the
// next is due, and each repo that keeps some and has no mount here (sidecar.LfsPruneStatusLines). The lines carry ids,
// counts and reasons only (I-13). A network with neither prints nothing.

package main

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// The control method `ur status` reads the prunes by.
const urMethodStatusLfsPrune = "status.lfs_prune"

// A hosted Sidecar's prune lines, from the prunes bound to it.
var urDaemonLfsPrune = func(ctx context.Context, running *sidecar.Sidecar) ([]string, error) {
	return running.LfsPruneStatusLines(ctx)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusLfsPruneMethods)
	urStatusSections = append(urStatusSections, printUrStatusLfsPrune)
}

// The prune method over target, when it hosts Sidecars. A network whose prunes are not bound yet has no lines.
func urStatusLfsPruneMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodStatusLfsPrune,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return urStatusCoverageOf(ctx, hosting.hosted(), urDaemonLfsPrune), nil
			},
		},
	}
}

// The prune lines, after the coverage: a daemon that does not answer the method, one of an earlier release, prints
// nothing more.
func printUrStatusLfsPrune(ctx context.Context, cli *urCli) {
	reply := &urStatusCoverageReply{}
	if err := cli.callDaemon(ctx, urMethodStatusLfsPrune, struct{}{}, false, reply); err != nil {
		return
	}
	printUrLfsPruneReply(cli, reply)
}

// Each network's lines as the daemon gave them.
func printUrLfsPruneReply(cli *urCli, reply *urStatusCoverageReply) {
	for _, network := range reply.Networks {
		for _, line := range network.Lines {
			cli.printf("%s\n", line)
		}
	}
}
