//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import "context"

// The run of a log stopped as moved says, as a whole move up reads it.
func ReadConfigHandoffForTest(ctx context.Context, sequencer *ConfigSequencer, id Id, moved *ConfigSequencerMoved) (*ConfigAdoption, error) {
	return readConfigHandoff(ctx, sequencer, id, moved)
}
