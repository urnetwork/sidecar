//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145 uses the approval fixture's inbox and ledger with the creating device's own cloud receipt store.

package sidecar

// Install only on a fresh device. A private gate leaves the source gate and its lookups untouched.
func InstallCloudApprovalGateForTest(device *Sidecar, source *ApprovalGate) (func(), error) {
	if device == nil || source == nil {
		return nil, ErrSidecarGateDenied
	}
	gate, err := NewApprovalGate(source.args, source.inbox, source.router, nil)
	if err != nil {
		return nil, err
	}
	gate.cloudCreateLookup = device.cloudCreateLookup
	remove := device.installGate(gate, true)
	if remove == nil {
		return nil, ErrSidecarGateDenied
	}
	return remove, nil
}
