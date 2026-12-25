//go:build !js && !ios && !android && !sdk_mobile_bind

// Whether a control-mode caller runs under a harness, for the acts RECORD.md gives to a person alone: a disclosure,
// an opening and an export that needs a confirmation (sections 9 and 11's who rows). A caller is under a harness
// when a run file's harness process is among its ancestors, as Sidecar.TaintAncestorRuns reads it: a run's of any
// network the daemon hosts, since a harness may run under another one than the call names. A caller whose
// ancestry cannot be read is taken as under one: the closed reading, since a refusal costs a person one more try from
// a terminal and a pass would let a prompt-injected agent's shell build a packet.

package sidecar

import (
	"context"
	"slices"
)

// Whether pid has a harness process of a run of this network, or of one hosted beside it, among its ancestors, itself
// included. True too when its ancestry or the run files cannot be read, but for those of another network whose keychain
// does not open (daemon_hosted_beside.go).
func (self *Sidecar) HarnessAncestor(ctx context.Context, pid int) bool {
	if under, err := self.HarnessAncestorKnown(ctx, pid); err != nil || under {
		return true
	}
	return slices.ContainsFunc(self.sidecarsHostedBeside(), func(beside *Sidecar) bool {
		under, err := beside.HarnessAncestorKnown(ctx, pid)
		return under || err != nil && !beside.RunsUnreadable(err)
	})
}

// HarnessAncestor of this network's own runs, for a caller with another way to tell: why the ancestry or the run files
// cannot be read, in place of the closed reading. ErrSidecarStoreLocked while the keychain is locked and before enrollment, when the run files say
// nothing either way.
func (self *Sidecar) HarnessAncestorKnown(ctx context.Context, pid int) (bool, error) {
	runs, err := self.Runs()
	if err != nil {
		return false, err
	}
	return harnessAncestorKnownOn(ctx, runs, SystemProcessTable(), self.settings.Ingest, pid)
}

// HarnessAncestor on a run store and a process table.
func harnessAncestorOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) bool {
	under, err := harnessAncestorKnownOn(ctx, runs, table, ingest, pid)
	return err != nil || under
}

// HarnessAncestorKnown on a run store and a process table.
func harnessAncestorKnownOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) (bool, error) {
	ancestors, err := ProcessAncestors(table, pid, ingest.AncestorDepthCount)
	if err != nil {
		return false, err
	}
	files, err := runs.List(ctx)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		process := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		if process.Known() && slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool { return ancestor.Identity == process }) {
			return true, nil
		}
	}
	return false, nil
}
