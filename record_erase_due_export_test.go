//go:build !ios_extension

package sidecar

// One pass over the erasures that are due, for the tests outside the package.

import "context"

// Goes on with the journaled erasures that are due, as each pass of the record's loop does.
func (self *RecordEraser) ResumeDueForTest(ctx context.Context) error {
	return self.resumeDue(ctx)
}
