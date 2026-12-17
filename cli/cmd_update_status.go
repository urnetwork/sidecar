// `ur status`'s update lines and the console's hint line (DESIGN-COMPUTE §45.8, §45.10, §45.13; DESIGN-UI.md CN1), read
// from the person's update state, so they need neither the daemon nor the network.
//
//	update    "ur 0.4.3 is out (this is 0.4.2): ur update" while the floor names a release above the running one; an
//	          expired statement, in §45.7's words; and the last check's failure, while no check passed after it.
//	          Nothing else: no notification, and nothing reported anywhere
//	daemon    a daemon of another release than this ur refuses its hello (version_skew), so on Linux, where it restarts
//	          on the release at ur's stable path at its idle minute (daemon_update.go), status says "the daemon runs
//	          0.4.2; ur is 0.4.3: it restarts when idle" in place of the daemon's status, which it cannot read
//	hint      the console's hint line as ur opens, "ur 0.4.3 is out · ur update", once a HintInterval for each
//	          release, kept in the state; the console's runner takes it (cli-bare-ur-console wires bare ur's console)

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// Prints `ur status`'s update lines after the daemon's, and answers callErr, the daemon's status call's error, or nil
// where that error was only a daemon of another release, which a line names instead.
func printUrUpdateStatus(ctx context.Context, cli *urCli, callErr error) error {
	updater := cli.updater()
	if line, ok := updater.skewLine(callErr); ok {
		fmt.Fprintf(cli.stdout, "daemon:     %s\n", line)
		callErr = nil
	}
	for _, line := range updater.statusLines(ctx) {
		fmt.Fprintf(cli.stdout, "update:     %s\n", line)
	}
	return callErr
}

// The line for a daemon that refused this ur's hello for running another release, where both are releases and the
// daemon restarts by itself (Linux); false for any other error.
func (self *urUpdater) skewLine(err error) (string, bool) {
	var refusal *sidecar.DaemonHelloRefusal
	if err == nil || !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonHelloErrorVersionSkew || self.host.goos != "linux" {
		return "", false
	}
	if _, err := parseUrUpdateVersion(refusal.Version); err != nil {
		return "", false
	}
	if _, err := parseUrUpdateVersion(self.host.version); err != nil {
		return "", false
	}
	return fmt.Sprintf("the daemon runs %s; ur is %s: it restarts when idle", refusal.Version, self.host.version), true
}

// The update lines: a newer release, an expired statement, and a last check that failed. None for a build from source.
func (self *urUpdater) statusLines(ctx context.Context) []string {
	running, err := parseUrUpdateVersion(self.host.version)
	if err != nil {
		return nil
	}
	state, err := self.readState()
	if err != nil {
		return []string{err.Error()}
	}
	lines := []string{}
	if floor, err := parseUrUpdateVersion(state.Floor); err == nil && 0 < floor.compare(running) {
		lines = append(lines, fmt.Sprintf("ur %s is out (this is %s): ur update", floor.text, running.text))
	}
	if !state.Expires.IsZero() {
		apiTime, apiKnown := self.host.apiTime(ctx)
		if judgeUrUpdateClock(self.settings, self.host.now(), apiTime, apiKnown, state.Signed).now.After(state.Expires) {
			lines = append(lines, urUpdateExpiredNote(state.Expires))
		}
	}
	if !state.CheckedAt.IsZero() && state.GoodAt.Before(state.CheckedAt) {
		lines = append(lines, fmt.Sprintf("the last check, at %s, failed: %s", state.CheckedAt.UTC().Format(time.DateTime+" UTC"), state.Result))
	}
	return lines
}

// The console's hint line as ur opens (DESIGN-UI.md CN1): "ur 0.4.3 is out · ur update" while the floor names a release
// above the running one, unless it named that release within HintInterval; empty otherwise, and while a check holds the
// person's update lock, which the console never waits for. Taking it keeps the release and the time in the state.
func (self *urCli) takeUpdateHint() string {
	updater := self.updater()
	running, err := parseUrUpdateVersion(updater.host.version)
	if err != nil {
		return ""
	}
	unlock, locked, err := updater.lockState(false)
	if err != nil || !locked {
		return ""
	}
	defer unlock()
	state, err := updater.readState()
	if err != nil {
		return ""
	}
	floor, err := parseUrUpdateVersion(state.Floor)
	if err != nil || floor.compare(running) <= 0 {
		return ""
	}
	now := updater.host.now()
	if state.HintVersion == floor.text && now.Sub(state.HintAt) < updater.settings.HintInterval {
		return ""
	}
	state.HintVersion, state.HintAt = floor.text, now
	if err := updater.writeState(state); err != nil {
		return ""
	}
	return fmt.Sprintf("ur %s is out · ur update", floor.text)
}
