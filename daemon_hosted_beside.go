//go:build !js && !ios && !android && !sdk_mobile_bind

// Whose runs a caller's ancestry is looked for in, where a daemon hosts several networks (§5.8). A harness runs under
// one of them, and a ur command its shell runs can name any. So whether a harness runs the caller (HarnessAncestor),
// and which runs a read of untrusted or private data taints and marks (TaintAncestorRuns, MarkAncestorRuns), asks the
// runs of every network the daemon hosts, and not only of the one the call names (§16.6: each run the command's process
// ancestry binds).
//
// Another network whose runs cannot be told, since its keychain is locked, lost or damaged, is passed over: it must not
// hold the person from every network that stands. The named network's own runs refuse then, as ever.

package sidecar

import (
	"errors"
)

// The other Sidecars of the daemon that hosts this one, in network id order: none where no daemon does.
func (self *Sidecar) sidecarsHostedBeside() []*Sidecar {
	hostedBeside := self.hostedBeside.Load()
	if hostedBeside == nil {
		return nil
	}
	return (*hostedBeside)()
}

// Has sidecar, which this daemon takes on, find the others it hosts by the registry as it stands at each call.
func (self *Daemon) showHostedBeside(sidecar *Sidecar) {
	hostedBeside := func() []*Sidecar {
		beside := []*Sidecar{}
		for _, network := range self.Sidecars() {
			if network.Sidecar != sidecar {
				beside = append(beside, network.Sidecar)
			}
		}
		return beside
	}
	sidecar.hostedBeside.Store(&hostedBeside)
}

// Whether err, from this network's run files, says that they cannot be told either way: its keychain is locked, lost or
// does not open, or it has none yet. A run file that does not open in an open keychain is none of these.
func (self *Sidecar) RunsUnreadable(err error) bool {
	return errors.Is(err, ErrSidecarStoreLocked) || errors.Is(err, ErrSidecarKeystoreLost) ||
		errors.Is(err, ErrSidecarStoreFailed) && self.Status().State == SidecarStateLocked
}

// Applies apply to this network's run store, whose error is the answer where it does not open, and to that of each
// network hosted beside it, joining what fails (the file header's passed over row).
func (self *Sidecar) onHostedRuns(apply func(runs *RunStore) error) error {
	runs, err := self.Runs()
	if err != nil {
		return err
	}
	errs := []error{apply(runs)}
	for _, beside := range self.sidecarsHostedBeside() {
		runs, err := beside.Runs()
		if err == nil {
			err = apply(runs)
		}
		if err != nil && !beside.RunsUnreadable(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
