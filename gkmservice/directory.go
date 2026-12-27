// The directory group's hint audience (KEYS-M6-01; §10.6's pending changes and late wraps rows, §10.9's
// Directory group hints row; owner decisions 113, 182). Every sidecar of a team but read_only ones writes the team
// directory, so a hint to all its writers would start a rotation at each, and each rotation stages about 1.3 KB a
// wrapped reader. In the directory group gkm therefore hints:
//
//	pending     when an entry shrinks or grows the key holders, and every PendingHintInterval while the gate is
//	            closed: the signer of the statement the hint answers, first, then the config writers
//	late wraps  wrap-pending for a late ask: the config writers, and once the ask is LateAskWidenAge old the other
//	            holders as in any group
//
// The signer acts at once and the config writers after 15 s plus jitter (the client's PendingCommitDelay); a writer no
// hint reaches rotates only for a push the gate refuses, after its own random wait (sidecar/gkm_directory.go).
//
// A signer that is no sidecar, a recovery key's hash or a Delegation's id, is hinted nothing: no client holds its
// topic.
//
// The listeners repo's group (DESIGN-COMPUTE §26.6; LSTN-M13-05) takes the same audience: every sidecar but a read_only
// one writes it, its own file, so its hints go to the signer and the config writers as the directory's do
// (sidecar.GkmSignerHintedGroup).

package gkmservice

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Whether a repo's group takes the directory group's hint audience: a team directory's, or the listeners repo's.
func gkmDirectoryRepo(repo *protocol.AclRepo) bool {
	return sidecar.GkmSignerHintedGroup(repo)
}
