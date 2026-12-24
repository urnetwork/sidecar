//go:build ios_extension

package sidecar

import "context"

// The forwarding role keeps no record, so it owes no entries and no index files.
func (self *Sidecar) flushRecord(ctx context.Context) {}
