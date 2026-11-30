// `ur status`'s git line (DESIGN-COMPUTE §13.12's telemetry of unsupported commands, §13.6; GIT-M13-07): the commands
// agents and people asked the bundled git for that it does not support, each by name alone with how often, read from
// the daemon's git.status, which keeps them in the network's local state. Nothing sends them anywhere, since no route
// for sending them is designed; they help a person choose what the bundled git adds next. Nothing is printed while none
// is counted or no daemon answers.

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Tunables of ur status's git line.
type urGitStatusSettings struct {
	// The most names the line shows, the most asked for first: 10; the rest are counted as "and N more".
	NameCount int
}

// The values above.
func defaultUrGitStatusSettings() *urGitStatusSettings {
	return &urGitStatusSettings{NameCount: 10}
}

// ur status's git line's settings, which a test replaces.
var urGitStatusLineSettings = defaultUrGitStatusSettings()

func init() {
	urStatusSections = append(urStatusSections, printUrStatusGit)
}

// The git line, after status's own.
func printUrStatusGit(ctx context.Context, cli *urCli) {
	reply := &sidecar.DaemonGitStatusResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGitStatus, &sidecar.DaemonGitStatusParams{}, false, reply); err != nil || len(reply.Unsupported) == 0 {
		return
	}
	cli.printf("%s\n", formatUrGitStatus(reply, urGitStatusLineSettings))
}

// The line for reply's counts.
func formatUrGitStatus(reply *sidecar.DaemonGitStatusResult, settings *urGitStatusSettings) string {
	parts := []string{}
	for at, count := range reply.Unsupported {
		if settings.NameCount <= at {
			parts = append(parts, fmt.Sprintf("and %d more", len(reply.Unsupported)-at))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", count.Name, count.Count))
	}
	return "git:        unsupported commands asked for: " + strings.Join(parts, ", ")
}
