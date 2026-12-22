// ur daemon's support.erase and support.erase_progress (QD-1761; AN-48; DESIGN-COMPUTE §28.12), the apps' second act
// after support.delete, so a remote Sidecar's app reaches the person's erasure of their own record of a deleted item
// (the root's support_erase.go):
//
//	support.erase           a Confirm method, the person's alone: sent confirmed once the person confirmed it in the
//	                        app's UI, apart from Delete's confirmation; refused to a caller with a harness process
//	                        among its ancestors (§28.6, RECORD.md section 8); answers the core's SupportRecordErasure,
//	                        its erasure_id, state and team_keeps_row
//	support.erase_progress  how far that erasure has gone, the person's read: waiting, erasing, done or failed
//
// No form of ur's calls them yet: `ur support delete` does not offer the erasure on /dev/tty.

package main

import (
	"github.com/urnetwork/sidecar"
)

// The control methods of the record's erasure, which the root package serves (support_daemon.go).
const (
	urMethodSupportErase         = sidecar.DaemonMethodSupportErase
	urMethodSupportEraseProgress = sidecar.DaemonMethodSupportEraseProgress
)

// Adds the erasure's control methods to the daemon's.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSupportEraseMethods)
}

// The erasure methods, over the daemon's hosted networks.
func urSupportEraseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return sidecar.DaemonSupportEraseMethods()
}
