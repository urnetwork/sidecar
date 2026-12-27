//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

// The end of a log that a whole move stopped, for the tests outside the package.

import "context"

// The run of a log stopped as moved says, as a whole move up reads it.
func ReadConfigHandoffForTest(ctx context.Context, sequencer *ConfigSequencer, id Id, moved *ConfigSequencerMoved) (*ConfigAdoption, error) {
	return readConfigHandoff(ctx, sequencer, id, moved)
}
