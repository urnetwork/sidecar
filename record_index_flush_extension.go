//go:build ios_extension

package sidecar

import "context"

// The forwarding role keeps no record, so it owes no index files.
func (self *Sidecar) flushRecordIndex(ctx context.Context) {}
