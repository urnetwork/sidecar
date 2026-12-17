//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's `enclaves` feature (fs145.go's header): this build registers no reader of it yet, so the run adds it to the
// process's implemented set through the root's sidecar_testhooks seam (AddAuthFeaturesImplementedForTest) before its
// world's network is created, which then turns it on from its first head as QD-1672 has it. fs145_untagged.go is the
// untagged build's half.

package fault

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// The enclaves feature implemented until the answered restore runs, or the Net ends.
func fs145ImplementEnclaves(net *Net) (func(), error) {
	restore := sidecar.AddAuthFeaturesImplementedForTest(sidecar.AuthFeatureEnclaves)
	context.AfterFunc(net.Context(), restore)
	return restore, nil
}
