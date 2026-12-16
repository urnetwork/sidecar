//go:build !ios_extension && !sidecar_http

// The agents' container as an enclave's Harness reaches it (DESIGN-COMPUTE §11.10, §7.5's enclave column; R-HARN-5,
// D-HARN-9, D-HARN-11, IC-14; HARN-M14-05's harnessContainer, brought forward for M11 under CO-57): the Harness runs as
// root in the enclave daemon's namespaces, outside the container, and starts each of its enclave-profile tools'
// processes inside it through ENC's EnclaveContainer.Exec, each in a cgroup leaf of its own that a kill ends whole.
//
//	profile  a Harness serves one profile: the enclave profile where HarnessArgs.Container is set, which only an
//	         enclave's Harness has, and the local profile everywhere else; an agent of the other profile is refused at
//	         start and at reopen, so a device never runs bash and an enclave never runs the local profile's workspace
//	         tools in the daemon's own namespaces; a spec naming no profile takes the Harness's own
//	taint    a tool that runs or reads in the container taints its run with harnessContainerTaint as it starts, before
//	         its process exists, so whatever the call pushes carries the bit (D-HARN-11); a taint that does not persist
//	         starts nothing, and nothing the container writes sets or clears a run's taint
//	refusal  an enclave-profile tool on a Harness with no container refuses its call (ErrHarnessContainerUnavailable)
//	         and runs nothing
//
// Built on every leg that builds the Harness, as ENC's container is as data; only the enclave leg's cli wires a
// container, and until `ur harness serve` installs that Harness (HARN-M14-05) none does.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The agents' container is not wired into this Harness, so no enclave-profile tool runs.
var ErrHarnessContainerUnavailable = errors.New("the agents' container is not wired into this Harness, so no enclave tool runs")

// The reason a tool that runs or reads in the agents' container taints its run with: the container socket's
// RunTaintEnclaveContainer, which the legs without the socket do not build, so a run that ran a command there reads as
// the container's to every rule that asks (oauth_enclave.go's private_container among them).
const harnessContainerTaint RunTaintReason = "enclave_container"

// The agents' container as the Harness uses it: ENC's EnclaveContainer. Implementations are safe for concurrent use.
type HarnessContainer interface {
	// Runs a process inside the running container as spec's user, returned started; the caller waits for it, once.
	// Its Wait returns only once its Stdout and Stderr are written in full, and its Kill ends it and everything it
	// started, wherever they went in the container (its cgroup leaf's cgroup.kill).
	Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error)
}

var _ HarnessContainer = (*EnclaveContainer)(nil)

// The profile this Harness serves: the enclave's where its container is wired, else the local one.
func (self *Harness) profile() HarnessProfile {
	if self.container != nil {
		return HarnessProfileEnclave
	}
	return HarnessProfileLocal
}

// The profile an agent of spec's profile runs in here, empty taking the Harness's own; refused where the Harness serves
// another.
func (self *Harness) agentProfile(profile HarnessProfile) (HarnessProfile, error) {
	if profile == "" {
		profile = self.profile()
	}
	if profile != self.profile() {
		return "", fmt.Errorf("%w: profile %s is not this Harness's", ErrHarnessSpecInvalid, profile)
	}
	return profile, nil
}
