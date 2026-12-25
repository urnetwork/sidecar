// What ur uninstall-daemon and ur indexer rm say of the enclaves this computer keeps, and how they end each
// appointment (DESIGN-COMPUTE §11.7's "When a keeper stops being one"). The person is asked once, on /dev/tty, by a
// question that names each enclave. With no network the uninstall goes on all the same: the appointment stays in
// the enclave's settings and ends as soon as a device of theirs can write there, which the command says.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The keeping methods over target's daemon.
func urEnclavesKeptMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return sidecar.DaemonEnclavesKeptMethods(devices.devicesDaemon())
}

// The enclaves this computer keeps. A daemon of an earlier release, which can't tell, stops nothing.
func readDaemonEnclavesKept(ctx context.Context, cli *urCli) ([]*sidecar.EnclaveKept, error) {
	kept := &sidecar.DaemonEnclavesKept{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodEnclavesKept, nil, false, kept); err != nil && !sidecar.IsDaemonMethodMissing(err) {
		return nil, fmt.Errorf("uninstall stopped: the enclaves this computer keeps could not be read: %w", err)
	}
	printKeepingUnread(cli, kept)
	return kept.Enclaves, nil
}

// The enclaves that lose their keeper with this device's designation. A daemon of an earlier release, which can't tell,
// stops nothing.
func readIndexerEnclavesKept(ctx context.Context, cli *urCli, params *sidecar.DaemonEnclavesKeptByIndexerParams) ([]*sidecar.EnclaveKept, error) {
	kept := &sidecar.DaemonEnclavesKept{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodEnclavesKeptByIndexer, params, false, kept); err != nil && !sidecar.IsDaemonMethodMissing(err) {
		return nil, err
	}
	printKeepingUnread(cli, kept)
	return kept.Enclaves, nil
}

// Says where to look when no answer can be read here.
func printKeepingUnread(cli *urCli, kept *sidecar.DaemonEnclavesKept) {
	if kept.Unread {
		cli.printf("Whether this computer keeps an enclave of yours can't be read now. If one names it, ur enclave ls on another of your devices says so.\n")
	}
}

// The start of a question that ends this computer's keeping: each enclave, why that ends, and what follows for it. ""
// for none.
func urEnclavesKeptText(kept []*sidecar.EnclaveKept, why string) string {
	text := ""
	for _, enclave := range kept {
		text += fmt.Sprintf("This computer keeps the enclave %s: %s, so after a loss or a suspension it waits for you.\n",
			sidecar.HarnessSanitizeLine(enclave.Name), why)
	}
	return text
}

// The names, for a sentence.
func urEnclaveKeptNames(kept []*sidecar.EnclaveKept) string {
	names := []string{}
	for _, enclave := range kept {
		names = append(names, sidecar.HarnessSanitizeLine(enclave.Name))
	}
	return strings.Join(names, ", ")
}

// Ends the appointments the person was just asked about. One that stands is said with how it ends, and the uninstall
// goes on.
func endDaemonEnclavesKept(ctx context.Context, cli *urCli, kept []*sidecar.EnclaveKept, purge bool) error {
	if len(kept) == 0 {
		return nil
	}
	end := &sidecar.DaemonEnclavesKeptEnd{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodEnclavesKeptEnd, nil, true, end); err != nil {
		return fmt.Errorf("uninstall stopped: this computer still keeps %s: %w", urEnclaveKeptNames(kept), err)
	}
	printKeepersEnded(cli, end.Ended)
	for _, enclave := range end.Left {
		name := sidecar.HarnessSanitizeLine(enclave.Name)
		cli.printf("The enclave %s still names this computer as its keeper: %s.\n", name, sidecar.HarnessSanitizeLine(end.Reason))
		if purge {
			// a device that left the network keeps nothing, and --purge goes on only once this one has left
			cli.printf("  That ends as this computer signs out of your network.\n")
			continue
		}
		cli.printf("  That ends as soon as ur runs here again with a network, or on another of your devices: ur enclave keeper %s off\n", name)
	}
	return nil
}

// Each enclave that has no keeper now, and how it gets another.
func printKeepersEnded(cli *urCli, ended []*sidecar.EnclaveKept) {
	for _, enclave := range ended {
		name := sidecar.HarnessSanitizeLine(enclave.Name)
		cli.printf("The enclave %s has no keeper now. To appoint another: ur enclave keeper %s <device>\n", name, name)
	}
}

// What came of the appointments that rested on a designation just retired, read from the settings anew. One that
// stands ends at the daemon's next look.
func printEnclaveKeepingEnded(ctx context.Context, cli *urCli, kept []*sidecar.EnclaveKept) error {
	if len(kept) == 0 {
		return nil
	}
	now := &sidecar.DaemonEnclavesKept{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodEnclavesKept, nil, false, now); err != nil {
		return fmt.Errorf("the designation is retired, and whether %s still names this device as its keeper could not be read: %w", urEnclaveKeptNames(kept), err)
	}
	standing := map[sidecar.Id]bool{}
	for _, enclave := range now.Enclaves {
		standing[enclave.EnclaveId] = true
	}
	ended := []*sidecar.EnclaveKept{}
	for _, enclave := range kept {
		if !standing[enclave.EnclaveId] && !now.Unread {
			ended = append(ended, enclave)
			continue
		}
		name := sidecar.HarnessSanitizeLine(enclave.Name)
		cli.printf("The enclave %s still names this device as its keeper. The daemon ends that by itself once it can, or you do: ur enclave keeper %s off\n", name, name)
	}
	printKeepersEnded(cli, ended)
	return nil
}
