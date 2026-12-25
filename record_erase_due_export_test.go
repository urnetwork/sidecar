//go:build !ios_extension

package sidecar

import "context"

// Goes on with the journaled erasures that are due, as each pass of the record's loop does.
func (self *RecordEraser) ResumeDueForTest(ctx context.Context) error {
	return self.resumeDue(ctx)
}
