//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// The error of a key call that waited for this device's log and did not see it come, for the external tests.
func GkmLogBehindForTest(needs, read uint64) error {
	return &GkmLogBehindError{Needs: needs, Read: read, Cause: errors.New("the log did not come within 1m0s"), ahead: ErrGkmAuthAhead}
}

// Whether a key call under ctx waits for no log.
func GkmPinWaitIsOffForTest(ctx context.Context) bool {
	return ctx.Value(gkmPinWaitOffKey{}) != nil
}

// Gives writer another ref to save its heads to.
func SetConfigWriterHeadsForTest(writer *ConfigWriter, heads ConfigHeadRef) {
	writer.args.Heads = heads
}
