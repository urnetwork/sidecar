// `ur status`'s directory lines (§16.11's revoke and readers rows; RECORD-M6-20; plan-RECORD-small-readings#13): for
// each hosted team network, this device's revocations still waiting for the directory's erasure runner, each with its
// age, and on a directory admin's device each erasure request waiting past 24 h and the oldest waiting
// (sidecar.DirectoryClient.ErasureStatusLines). A personal network, or a team whose directory does not exist yet,
// has none of these. Under them, for every network, each erasure this device ran or tried that isn't done, with what is
// left, when it goes on, and since when a part of it couldn't be reached (§11.12's reconcile row; §5.4's erasure event;
// sidecar.Sidecar.StandingErasures). The lines carry ids, counts and times only (I-13).

package main

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The control method `ur status` reads the directory's lines by.
const urMethodStatusDirectory = "status.directory"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusDirectoryMethods)
	urStatusSections = append(urStatusSections, printUrStatusDirectory)
}

// One hosted network's directory lines.
type urNetworkDirectoryLines struct {
	NetworkId sidecar.Id `json:"network_id"`
	Lines     []string   `json:"lines,omitempty"`
}

// How an erasure's line writes a time.
const urStatusErasureTimeLayout = "2006-01-02 15:04 UTC"

// status.directory's reply: each hosted network with a line to show.
type urStatusDirectoryReply struct {
	Networks []*urNetworkDirectoryLines `json:"networks,omitempty"`
}

// The directory method over target, when it hosts Sidecars.
func urStatusDirectoryMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodStatusDirectory,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return urStatusDirectoryOf(hosting.hosted(), func(running *sidecar.Sidecar) []string {
					return append(urDirectoryErasureLines(running), urStandingErasureLines(running)...)
				}), nil
			},
		},
	}
}

// A hosted Sidecar's directory lines: its team directory's, none outside a team network.
func urDirectoryErasureLines(running *sidecar.Sidecar) []string {
	if running == nil {
		return nil
	}
	client := running.Directory()
	if client == nil {
		return nil
	}
	return client.ErasureStatusLines(nil)
}

// A hosted Sidecar's erasures that aren't done.
func urStandingErasureLines(running *sidecar.Sidecar) []string {
	if running == nil {
		return nil
	}
	lines := []string{}
	for _, standing := range running.StandingErasures() {
		lines = append(lines, urStandingErasureLine(standing.RepoId, standing.Erasure))
	}
	return lines
}

// One erasure's line.
func urStandingErasureLine(repoId sidecar.Id, erasure *sidecar.SidecarErasure) string {
	line := fmt.Sprintf("erasure:    still erasing in repo %s", repoId)
	if 0 < erasure.ObjectsLeft {
		line += fmt.Sprintf(", %d files left", erasure.ObjectsLeft)
	}
	if erasure.State == sidecar.SidecarErasureWaiting && !erasure.NextTry.IsZero() {
		line += fmt.Sprintf(", goes on at %s", erasure.NextTry.UTC().Format(urStatusErasureTimeLayout))
	}
	if !erasure.Unreached.IsZero() {
		line += fmt.Sprintf("; a part is left that couldn't be reached, last tried %s", erasure.Unreached.UTC().Format(urStatusErasureTimeLayout))
	}
	return line
}

// Each hosted network's lines through lines, a network with none left out.
func urStatusDirectoryOf(hosted []sidecar.DaemonNetwork, lines func(running *sidecar.Sidecar) []string) *urStatusDirectoryReply {
	reply := &urStatusDirectoryReply{}
	for _, network := range hosted {
		networkLines := lines(network.Sidecar)
		if len(networkLines) == 0 {
			continue
		}
		reply.Networks = append(reply.Networks, &urNetworkDirectoryLines{NetworkId: network.NetworkId, Lines: networkLines})
	}
	return reply
}

// The directory lines, after status's own: a daemon that does not answer the method says so in one line.
func printUrStatusDirectory(ctx context.Context, cli *urCli) {
	reply := &urStatusDirectoryReply{}
	if err := cli.callDaemon(ctx, urMethodStatusDirectory, struct{}{}, false, reply); err != nil {
		fmt.Fprintf(cli.stdout, "directory:  not read: %s\n", err)
		return
	}
	printUrDirectoryReply(cli, reply)
}

// Each network's lines as the daemon gave them.
func printUrDirectoryReply(cli *urCli, reply *urStatusDirectoryReply) {
	for _, network := range reply.Networks {
		for _, line := range network.Lines {
			fmt.Fprintf(cli.stdout, "%s\n", line)
		}
	}
}
