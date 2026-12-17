//go:build !ios_extension && !sidecar_http

// Whether a Sidecar's Harness holds a run open, for the daemon's idle minute after an update (DESIGN-COMPUTE §45.8,
// D-UPD-9; cli's daemon_update.go), which waits for no run, harness session or transfer to be open.

package sidecar

// Whether this Sidecar's Harness holds a run open, as its component's Active says, read without adding the component,
// which Harness adds at first use: false before any run started, and on a Sidecar that has not started.
func (self *Sidecar) HarnessRunOpen() bool {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	return err == nil && component.harness.Active()
}
