// Every barrier gkmservice calls (§22.4, §22.8): the names a fault schedule holds, listed once here so a schedule
// and the code agree. KEYS-M2-12 names them all, and each route's task calls its own around the conditional write
// that is its linearization point.
//
// A name is gkm.<step>.before or gkm.<step>.after. A key says which instance is held, an opaque id or a pair of
// them joined by a colon, never a path or a name (I-13): a group's step is keyed by the group's id in
// sidecar.EvsKeyId's form, or <group>:<g> for one generation.
//
// Each hook may block for as long as a schedule holds it, so none is called with a state lock held.

package gkmservice

import (
	"strconv"

	"github.com/urnetwork/sidecar"
)

const (
	// Around each If-None-Match create of POST /gkm/groups, the GroupForm and gen/1, and around a re-form's GroupForm's
	// (KEYS-M2-14), keyed by the group.
	BarrierGroupCreateBefore = "gkm.group_create.before"
	BarrierGroupCreateAfter  = "gkm.group_create.after"
	// Around the owner marker's If-None-Match, the first write of a creation or a re-form (DESIGN-DETAILS 6.2.2),
	// keyed by the group.
	BarrierGroupOwnerBefore = "gkm.group_owner.before"
	BarrierGroupOwnerAfter  = "gkm.group_owner.after"
	// Around each conditional write of a group's closing marker, gkm/<group_id>/closed, the first write of a re-form
	// of that group (QD-1186), keyed by the group it closes.
	BarrierGroupCloseBefore = "gkm.group_close.before"
	BarrierGroupCloseAfter  = "gkm.group_close.after"
	// Around the If-None-Match create of a closing's verdict, gkm/<group_id>/closing/<h>, which settles whether its
	// form is filed (QD-1186), keyed by the group it closes.
	BarrierGroupClosingBefore = "gkm.group_closing.before"
	BarrierGroupClosingAfter  = "gkm.group_closing.after"
	// Around gen/<g>'s If-None-Match, the claim that is the only place a generation exists (KEYS-M2-15), keyed by
	// <group>:<g>.
	BarrierGenClaimBefore = "gkm.gen_claim.before"
	BarrierGenClaimAfter  = "gkm.gen_claim.after"
	// Around a wrap/ or recovery/ object's If-None-Match (KEYS-M2-15), keyed by <group>:<g>.
	BarrierWrapPutBefore = "gkm.wrap_put.before"
	BarrierWrapPutAfter  = "gkm.wrap_put.after"
	// Around a forwarding Delegation's reader key object's If-None-Match, dkey/<network_id>/<delegation_id>
	// (KEYS-M8-01, QD-763), keyed by the delegation_id in 64 hex characters.
	BarrierDelegationKeyPutBefore = "gkm.dkey_put.before"
	BarrierDelegationKeyPutAfter  = "gkm.dkey_put.after"
)

// A group's barrier key.
func gkmBarrierGroupKey(groupId sidecar.Id) string {
	return sidecar.EvsKeyId(groupId)
}

// One generation's barrier key: <group>:<g>.
func gkmBarrierNumberKey(groupId sidecar.Id, number uint64) string {
	return sidecar.EvsKeyId(groupId) + ":" + strconv.FormatUint(number, 10)
}
