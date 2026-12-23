//go:build !sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's `enclaves` feature on the untagged build (fs145_testhooks.go's other half): this build registers no reader
// of it, and only the sidecar_testhooks build may add it, so FS-145 fails at its setup with a named error, never a
// world in which every enclave's admission is refused.

package fault

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The untagged build implements no `enclaves` feature and has no seam to add one.
var errFs145EnclavesUnimplemented = errors.New("FS-145: this build implements no enclaves feature; run it under sidecar_testhooks")

// See errFs145EnclavesUnimplemented.
func fs145ImplementEnclaves(net *Net) (func(), error) {
	return nil, errFs145EnclavesUnimplemented
}

// An untagged device cannot take a test release policy.
func fs145ConfirmDisclosures(ctx context.Context, world *fs145World, policies *computetest.FakeComputePolicy) error {
	return errFs145EnclavesUnimplemented
}

// The approval fixture is available only alongside the test policy.
func fs145InstallApproval(net *Net, world *fs145World) error {
	return errFs145EnclavesUnimplemented
}

// An untagged world cannot authorize a restart.
func fs145ApproveRestart(ctx context.Context, world *fs145World, name string, status *sidecar.CloudStackStatus) error {
	return errFs145EnclavesUnimplemented
}

// An untagged world cannot decide one either.
func fs145DecideRestart(ctx context.Context, world *fs145World, name string, status *sidecar.CloudStackStatus, approve bool) error {
	return errFs145EnclavesUnimplemented
}

// An untagged world cannot authorize a create.
func fs145ApproveCreate(ctx context.Context, world *fs145World, params *sidecar.DaemonCloudCreateParams, name string) (sidecar.Id, error) {
	return sidecar.Id{}, errFs145EnclavesUnimplemented
}
