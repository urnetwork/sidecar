// 5c (§11.8): repo/ active, §11.8's refs table, and the storage limit.
//
// The refs table, as evs holds it from the token's honored rights and its sidecar (readers hold the same table from
// the access log, evs_verify.go's evsCheckRefRules):
//
//	ref kind                     mode         writer                          FORCE, DELETE           other flags
//	shared (main, ...)           git or file  rw                              admin                   IMMUTABLE ref: DELETE only
//	owned, general and config    git or file  its sidecar, rw                 its sidecar             CLOSURE (admin)
//	owned, record-class stream   file         its sidecar, rw, creates only,  refused                 BASE, CLOSURE (admin)
//	                                          a directory taking add-only
//	                                          deltas (QD-722)
//	deposit                      file         its depositor, creates only     refused                 CONSUME (rw)
//	erasure (per repo)           file         admin, creates only             refused                 ERASE (admin)
//
// The creates-only rule is sidecar.EvsCreatesOnlyRefusal, which readers apply too (evs_creates_only.go): a stream's
// directory delta adds rows only, at its base + 1, on the directory's newest version as step 4 read it, which for a
// folded table is its delta's at names_through (push_step4.go), the path standing as a directory; every other change
// on a base, and every removal, is 409 PATH_CONFLICT, final, naming the paths.
//
// and with it: the erasure ref's public id carries the erasure kind and no other id does, a deposit ref's id is its
// depositor's public one (plan-EVS1-ref-name-bytes#3); a ref's first push sets its kind, mode and owner, which every
// later push repeats (409 REF_MODE), as replaying readers require; only git-mode refs take overlays; a creating push,
// on no head, a placeholder or a deleted head, alone carries payload sections 15 and 16, its sealed ref name and
// overlay base, the base a git-mode ref other than its own at a version that ref has, and on the first push after a
// DELETE the head's base again (DESIGN-DETAILS 8.2.2, question evs1-m2-01-ref-creation-fields); IMMUTABLE, which
// tags carry, goes only on git-mode refs, and a ref whose head push carried it takes only a DELETE; PATH_EPOCH never
// goes on deposit or erasure refs, which stay at path epoch 1 (plan-EVS1-epoch-kinds#2); and BASE, ERASE and CLOSURE
// take admin wherever they go. A BASE's changes are only removals and it introduces nothing, a CONSUME's are only
// removals (plan-EVS1-v1-unspecified#6, §11.12); a CLOSURE's and an ERASE's own rules are EVS1-M2-20's, behind
// PushView.ErasureRules.
//
// What settles for good is final: shredding, every ref rule and every change-shape rule, since each is a property of
// the statement or of a head that never changes it. Keying, deletion, scope and the storage limit can change, so they
// are recorded; and keying and deletion, which the creator's activation and a restore move on to active, are answered
// only from a repo/ read from the cluster, as every refusal is from a cluster head (evsRepoStateMovesOn).

package evsservice

import (
	"bytes"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// 5c: repo/'s state and format, §19.11's format2 gate for a push carrying format 2, the refs table, then the storage
// limit.
func CheckRefs(view *PushView) *EvsCheckRefusal {
	if refusal := checkRepoState(view.Repo, view.InstanceFormat); refusal != nil {
		return refusal
	}
	if refusal := checkFormat2Gate(view); refusal != nil {
		return refusal
	}
	if view.Repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		if err := sidecar.EvsCheckListenersRepoRef(view.Statement.Push); err != nil {
			return newEvsCheckRefusal(EvsCheckReasonRefRule, "a listeners repo needs ordinary shared file-mode pushes")
		}
		if refusal := checkListenersRepoChanges(view); refusal != nil {
			return refusal
		}
	}
	if refusal := checkRefTable(view); refusal != nil {
		return refusal
	}
	return checkStorageLimit(view)
}

// §11.6's format row at 5c: a push carrying a format-2 value from a network outside the format2 gate is 409
// VERSIONING, recorded, since a gate can change (plan-EVS2-small-readings#3). A format-1 instance never reaches
// here with one, having refused it as needing format 2 (push.go).
func checkFormat2Gate(view *PushView) *EvsCheckRefusal {
	if !view.NeedsFormat2 || view.Format2Admitted {
		return nil
	}
	return newEvsCheckRefusal(EvsCheckReasonFormat2Gate, "a format-2 push from a network outside the format2 gate")
}

// repo/ active and of a format the instance writes: a repo/ past instanceFormat, a format-2 repo on a format-1
// instance, answers 503 and writes nothing (plan-EVS1-format-unsupported#4). A repo/ step 4 did not read, or an
// instance format the view does not give, refuses 503. A store migration's states answer checkMigrationState's
// refusals (§11.12's Migration), which a push's 5c reads first and the path-epoch routes read here.
func checkRepoState(repo *protocol.EvsRepoObject, instanceFormat uint32) *EvsCheckRefusal {
	if repo == nil {
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, "no repo/ read")
	}
	if instanceFormat != sidecar.EvsRepoFormat1 && instanceFormat != sidecar.EvsRepoFormat2 {
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, fmt.Sprintf("an instance format of %d", instanceFormat))
	}
	switch repo.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE:
	case protocol.EvsRepoState_EVS_REPO_KEYING:
		return newEvsCheckRefusal(EvsCheckReasonRepoKeying, "repo/ keying")
	case protocol.EvsRepoState_EVS_REPO_DELETED:
		return newEvsCheckRefusal(EvsCheckReasonRepoDeleted, "repo/ deleted")
	case protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
		return newEvsCheckRefusal(EvsCheckReasonRepoShredding, "repo/ shredding or shredded")
	default:
		if refusal := checkMigrationState(repo); refusal != nil {
			return refusal
		}
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, fmt.Sprintf("repo/ state %d", repo.GetState()))
	}
	if instanceFormat < repo.GetFormat() {
		return newEvsCheckRefusal(EvsCheckReasonRepoFormat, fmt.Sprintf("a repo of format %d at an instance of format %d", repo.GetFormat(), instanceFormat))
	}
	return nil
}

// Whether refusal is one on a repo/ state a transition still moves on to active: keying, which the creator's
// activation ends, and deleted, which a restore ends (§11.12's state row). Read from a cache, such a state may already
// have moved on, and the refusal, recorded, would stand for the push id: a push answers it only from a repo/ read
// from the cluster (push.go's restsOnCache). Shredding is final and a format past the instance's only rises, so
// neither needs one.
func evsRepoStateMovesOn(refusal *EvsCheckRefusal) bool {
	return refusal.Reason == EvsCheckReasonRepoKeying || refusal.Reason == EvsCheckReasonRepoDeleted
}

// The refs table: see the file header.
func checkRefTable(view *PushView) *EvsCheckRefusal {
	push := view.Statement.Push
	refId := sidecar.Id(push.GetRefId())
	refKind := protocol.EvsRefKind(push.GetRefKind())
	refMode := protocol.EvsRefMode(push.GetRefMode())
	recordClass := sidecar.EvsRepoKindRecordClass(view.Repo.GetKind())
	refRule := func(format string, args ...any) *EvsCheckRefusal {
		return newEvsCheckRefusal(EvsCheckReasonRefRule, fmt.Sprintf(format, args...))
	}
	scope := func(format string, args ...any) *EvsCheckRefusal {
		return newEvsCheckRefusal(EvsCheckReasonScope, fmt.Sprintf(format, args...))
	}
	admin := view.Rights.Has(sidecar.AclEvsAdmin)
	write := view.Rights.Has(sidecar.AclEvsWrite)

	// ids and owners
	if (refId == sidecar.EvsErasureRefId(view.RepoId)) != (refKind == protocol.EvsRefKind_EVS_REF_ERASURE) {
		return refRule("the erasure ref's id and the erasure kind go together")
	}
	ownerId, ownerErr := sidecar.IdFromBytes(push.GetOwnerSidecarId())
	switch refKind {
	case protocol.EvsRefKind_EVS_REF_SHARED, protocol.EvsRefKind_EVS_REF_ERASURE:
		if len(push.GetOwnerSidecarId()) != 0 {
			return refRule("a %s ref with an owner", refKind)
		}
	case protocol.EvsRefKind_EVS_REF_OWNED:
		if ownerErr != nil {
			return refRule("an owned ref with no owner")
		}
	case protocol.EvsRefKind_EVS_REF_DEPOSIT:
		if ownerErr != nil || sidecar.EvsDepositRefId(view.RepoId, ownerId) != refId {
			return refRule("a deposit ref not at its depositor's id")
		}
	default:
		return refRule("ref kind %d", refKind)
	}

	// modes, and what the head fixed
	fileOnly := refKind == protocol.EvsRefKind_EVS_REF_DEPOSIT || refKind == protocol.EvsRefKind_EVS_REF_ERASURE ||
		(refKind == protocol.EvsRefKind_EVS_REF_OWNED && recordClass)
	if fileOnly && refMode != protocol.EvsRefMode_EVS_REF_FILE {
		return refRule("a %s ref of mode %s", refKind, refMode)
	}
	if view.headExists() {
		head := view.Head
		if head.GetRefKind() != push.GetRefKind() || head.GetRefMode() != push.GetRefMode() ||
			!bytes.Equal(head.GetOwnerSidecarId(), push.GetOwnerSidecarId()) {
			return refRule("a kind, mode or owner other than the head's")
		}
		if head.GetBase() != nil && refMode != protocol.EvsRefMode_EVS_REF_GIT {
			return refRule("an overlay of a file-mode ref")
		}
		if !head.GetDeleted() && view.HeadFlags&uint32(protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE) != 0 && !view.has(protocol.EvsPushFlag_EVS_PUSH_DELETE) {
			return refRule("an IMMUTABLE ref takes only a DELETE")
		}
	}
	if refusal := checkCreatingSections(view, refMode); refusal != nil {
		return refusal
	}

	// the flags each ref kind takes
	switch {
	case view.has(protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE) && refMode != protocol.EvsRefMode_EVS_REF_GIT:
		return refRule("IMMUTABLE on a file-mode ref")
	case (view.has(protocol.EvsPushFlag_EVS_PUSH_FORCE) || view.has(protocol.EvsPushFlag_EVS_PUSH_DELETE)) && fileOnly:
		return refRule("FORCE or DELETE on a %s ref", refKind)
	case view.has(protocol.EvsPushFlag_EVS_PUSH_BASE) && !(refKind == protocol.EvsRefKind_EVS_REF_OWNED && recordClass):
		return refRule("BASE outside a record-class stream")
	case view.has(protocol.EvsPushFlag_EVS_PUSH_CONSUME) && refKind != protocol.EvsRefKind_EVS_REF_DEPOSIT:
		return refRule("CONSUME outside a deposit ref")
	case view.has(protocol.EvsPushFlag_EVS_PUSH_ERASE) && refKind != protocol.EvsRefKind_EVS_REF_ERASURE:
		return refRule("ERASE outside the erasure ref")
	case view.has(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) &&
		(refKind == protocol.EvsRefKind_EVS_REF_DEPOSIT || refKind == protocol.EvsRefKind_EVS_REF_ERASURE):
		return refRule("CLOSURE on a %s ref", refKind)
	case view.has(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) &&
		(refKind == protocol.EvsRefKind_EVS_REF_DEPOSIT || refKind == protocol.EvsRefKind_EVS_REF_ERASURE):
		return refRule("PATH_EPOCH on a %s ref", refKind)
	}

	// admin wherever these go
	if !admin && (view.has(protocol.EvsPushFlag_EVS_PUSH_BASE) || view.has(protocol.EvsPushFlag_EVS_PUSH_ERASE) ||
		view.has(protocol.EvsPushFlag_EVS_PUSH_CLOSURE)) {
		return scope("BASE, ERASE or CLOSURE below admin")
	}

	// the writer each ref kind takes
	signerOwns := ownerErr == nil && ownerId == view.TokenSidecarId
	switch refKind {
	case protocol.EvsRefKind_EVS_REF_SHARED:
		if !write {
			return scope("a shared ref below rw")
		}
		if (view.has(protocol.EvsPushFlag_EVS_PUSH_FORCE) || view.has(protocol.EvsPushFlag_EVS_PUSH_DELETE)) && !admin {
			return scope("FORCE or DELETE on a shared ref below admin")
		}
	case protocol.EvsRefKind_EVS_REF_OWNED:
		adminPush := view.has(protocol.EvsPushFlag_EVS_PUSH_BASE) || view.has(protocol.EvsPushFlag_EVS_PUSH_CLOSURE)
		if !signerOwns && !(recordClass && adminPush) {
			return refRule("an owned ref written by another sidecar")
		}
		if !write {
			return scope("an owned ref below rw")
		}
		if recordClass && !adminPush {
			// a stream's directories grow by add-only deltas (QD-722)
			if refusal := checkCreatesOnly(view, true); refusal != nil {
				return refusal
			}
		}
	case protocol.EvsRefKind_EVS_REF_DEPOSIT:
		if view.has(protocol.EvsPushFlag_EVS_PUSH_CONSUME) {
			if !write {
				return scope("a CONSUME below rw")
			}
			return checkRemovalsOnly(view, "a CONSUME's changes are removals")
		}
		if !signerOwns {
			return refRule("a deposit by another sidecar than its depositor")
		}
		if !view.Rights.Has(sidecar.AclEvsDeposit) && !write {
			return scope("a deposit below deposit")
		}
		if refusal := checkCreatesOnly(view, false); refusal != nil {
			return refusal
		}
	case protocol.EvsRefKind_EVS_REF_ERASURE:
		if !admin {
			return scope("the erasure ref below admin")
		}
		if refusal := checkCreatesOnly(view, false); refusal != nil {
			return refusal
		}
	}
	if view.has(protocol.EvsPushFlag_EVS_PUSH_BASE) {
		if refusal := checkRemovalsOnly(view, "a BASE's changes are removals"); refusal != nil {
			return refusal
		}
		if 0 < len(view.Payload.NewObjects) || 0 < len(view.Payload.SlotBodies) {
			return newEvsCheckRefusal(EvsCheckReasonChangeShape, "a BASE that introduces an object")
		}
	}
	return nil
}

// Payload sections 15 and 16: only on a creating push, the base only on a git-mode one, naming a git-mode ref other
// than its own at a version that ref has, and after a DELETE the head's own base. All 409 REF_MODE, final: each is a
// property of the statement and of heads whose kind, mode and versions never change.
func checkCreatingSections(view *PushView, refMode protocol.EvsRefMode) *EvsCheckRefusal {
	payload := view.Payload
	if len(payload.RefName) == 0 && payload.Base == nil && !(view.headExists() && view.Head.GetDeleted()) {
		return nil
	}
	refRule := func(detail string) *EvsCheckRefusal {
		return newEvsCheckRefusal(EvsCheckReasonRefRule, detail)
	}
	creating := !view.headExists() || view.Head.GetDeleted()
	if !creating {
		return refRule("a ref name or overlay base on a push that does not create its ref")
	}
	if payload.Base != nil && refMode != protocol.EvsRefMode_EVS_REF_GIT {
		return refRule("an overlay base on a file-mode push")
	}
	if view.headExists() && view.Head.GetDeleted() {
		// the first push after a DELETE repeats the head's base, none for none
		if !proto.Equal(view.Head.GetBase(), payload.Base) && !(view.Head.GetBase() == nil && payload.Base == nil) {
			return refRule("a re-creating push whose base is not the head's")
		}
		return nil
	}
	if payload.Base == nil {
		return nil
	}
	base := view.OverlayBase
	if base == nil {
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, "an overlay base step 4 did not read")
	}
	if base.GetVersion() < payload.Base.GetVersion() || base.GetRefMode() != uint32(protocol.EvsRefMode_EVS_REF_GIT) {
		return refRule("an overlay base naming a ref that is not git mode or not at that version")
	}
	return nil
}

// A creates-only ref's changes: each creates its path, writing a version on base 0, or, where deltas (a record-class
// stream), adds rows to a standing directory on its newest version (sidecar.EvsCreatesOnlyRefusal). 409 naming the
// others. A delta's path step 4 did not read refuses 503, as 5g does.
func checkCreatesOnly(view *PushView, deltas bool) *EvsCheckRefusal {
	conflicts := []*sidecar.EvsCheckedChange{}
	detail := ""
	for _, change := range view.Payload.Changes {
		var path *sidecar.EvsCreatesOnlyPath
		if deltas && change.WritesEntry() && change.Change.GetBaseEntryVersion() != 0 {
			read := view.Paths[change.TokenPath.KeyString()]
			if read == nil || read.Newest == nil {
				return newEvsCheckRefusal(EvsCheckReasonUnchecked, "a changed path step 4 did not read")
			}
			path = &sidecar.EvsCreatesOnlyPath{Exists: read.Newest.Exists, Directory: read.Newest.Directory, Version: read.DirectoryVersion}
		}
		if refusal := sidecar.EvsCreatesOnlyRefusal(change, deltas, path); refusal != "" {
			if detail == "" {
				detail = refusal
			}
			conflicts = append(conflicts, change)
		}
	}
	if len(conflicts) == 0 {
		return nil
	}
	refusal := newEvsCheckRefusal(EvsCheckReasonChangeShape, "a creates-only ref's change: "+detail)
	refusal.Paths = evsChangePaths(conflicts)
	return refusal
}

// Every change a removal. 409 naming the others.
func checkRemovalsOnly(view *PushView, detail string) *EvsCheckRefusal {
	conflicts := []*sidecar.EvsCheckedChange{}
	for _, change := range view.Payload.Changes {
		if change.WritesEntry() {
			conflicts = append(conflicts, change)
		}
	}
	if len(conflicts) == 0 {
		return nil
	}
	refusal := newEvsCheckRefusal(EvsCheckReasonChangeShape, detail)
	refusal.Paths = evsChangePaths(conflicts)
	return refusal
}

// Whether the push is a mail deposit (QuotaPush.MailDeposit): to a DEPOSIT ref in a repo the newest verified state
// projects as a MAILBOX, or as a general repo whose inbox is GROUP or ADMIN (D-MAIL-21). A repo the state does not
// hold, or a view with no state, is no mail, which a grace refuses (fails closed).
func checkMailDeposit(view *PushView) bool {
	if view.Statement == nil || view.Auth == nil {
		return false
	}
	row := view.Auth.Repo(view.RepoId)
	if row == nil {
		return false
	}
	return QuotaMailDeposit(view.Statement.Push.GetRefKind(), row.GetKind(), row.GetInbox())
}

// §11.13's storage limit through the quota gate, which classifies the push as payload or maintenance (QuotaPush):
// a refusal is recorded, and a quota's rate refuses nothing. The network's own QuotaRefusal comes first, as for an
// upload; then, while the repo's cluster stands at its cohort limit, what the storage limit refuses answers 507
// CLUSTER_FULL with Retry-After, recorded too (§19.9's cohorts row, §11.20).
func checkStorageLimit(view *PushView) *EvsCheckRefusal {
	if view.Quota == nil {
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, "no storage limit to classify against")
	}
	quotaPush := &QuotaPush{
		NetworkId:     connect.Id(view.NetworkId),
		Flags:         view.Statement.Push.GetFlags(),
		Authorization: view.Repo.GetKind() == protocol.RepoKind_REPO_KIND_CONFIG || view.Repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG,
		MailDeposit:   checkMailDeposit(view),
	}
	for _, object := range view.Payload.NewObjects {
		switch object.Kind {
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT:
			quotaPush.NewSegmentCount += 1
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
			// format 2's staged segment is new payload (§11.13's limit row; EVS2-M10-06)
			quotaPush.StagedSegmentCount += 1
		}
	}
	for _, change := range view.Payload.Changes {
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil || change.EntryVersion == nil {
			continue
		}
		for _, locator := range entry.GetChain() {
			if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_INLINE {
				quotaPush.InlineRecordCount += 1
			}
		}
	}
	quotaPush.DropGrows = quotaDropPush(quotaPush) && view.Stage != PushStagePart && !dropUploadsFit(view)
	quotaRefusal := view.Quota.CheckPush(quotaPush)
	if quotaRefusal == nil {
		if view.ClusterFull && QuotaRefusesAtLimit(quotaPush) {
			refusal := newEvsCheckRefusal(EvsCheckReasonClusterFull, "the storage limit at the cluster's cohort limit")
			refusal.RetryAfter = view.ClusterFullRetryAfter
			return refusal
		}
		return nil
	}
	var refusal *EvsCheckRefusal
	switch {
	case 0 < quotaRefusal.RetryAfterMs:
		refusal = newEvsCheckRefusal(EvsCheckReasonQuotaRate, "a quota's rate")
		refusal.RetryAfter = time.Duration(quotaRefusal.RetryAfterMs) * time.Millisecond
	default:
		refusal = newEvsCheckRefusal(EvsCheckReasonQuota, "the storage limit")
		if quotaRefusal.Upgrade {
			refusal.Code = protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT
		}
	}
	refusal.Quota = quotaRefusal
	return refusal
}
