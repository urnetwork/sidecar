//go:build !ios_extension && !sidecar_http

// One line of versions for each schedule, whatever its devices wrote at the same time. Each writes after the version that it
// has read, so two entries can replace the same one: what the runner wrote and a person's change, or a person's changes on two
// devices. Every reader settles that alike, by the entries alone and in whatever order it reads them, and no other schedule of
// the vault is lost with it (§29.10):
//
//	run beside a change  the change stands after what the runner wrote, over that run too, and the last run is the runner's.
//	                     Where the change names another runner, the first one's runs that it hadn't read are left out
//	two changes          the one that turns the schedule off stands, then one that pauses it, then one that only narrows it
//	                     and leaves no more than any approval beside it does, then the one that reached the log first. One
//	                     that gives more and that its person didn't approve stands before none
//	overtaken            the other change and all that was written after it: kept in the log, and in no line. Its runs still
//	                     count, and their times are used up. Where it ends turned off, and nothing was approved later, the
//	                     schedule is off
//
// Two entries of one runner that replace the same version stay a branch, which proves nothing.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// This change as its device would have written it had it read previous.
func (self *programScheduleVersion) changedAfter(previous *programScheduleVersion) *programScheduleVersion {
	changed := *self
	changed.body = proto.Clone(self.body).(*protocol.ProgramScheduleBody)
	changed.body.Replaces = previous.entryId.Bytes()
	changed.body.LastTimeMillis = previous.body.GetLastTimeMillis()
	changed.body.LastRunId = bytes.Clone(previous.body.GetLastRunId())
	changed.body.LastOutcome = previous.body.GetLastOutcome()
	changed.body.LastResultJson = bytes.Clone(previous.body.GetLastResultJson())
	return &changed
}

// Whether is lets a run do or cost anything that was, under the same approval, doesn't. One that can't be read does.
func programScheduleWidens(was, is *protocol.ProgramScheduleBody) bool {
	had, has := was.GetNarrowedScopeJson(), is.GetNarrowedScopeJson()
	switch {
	case was.GetCatchUpMinutes() < is.GetCatchUpMinutes() || was.GetPauseLimitMinutes() < is.GetPauseLimitMinutes():
		return true
	case bytes.Equal(had, has):
		return false
	case len(had) == 0 || len(has) == 0:
		// no run starts on a scope that is wider than the approval's (ProgramStandingEffective)
		return len(has) == 0
	}
	scopes := [2]*ProgramStandingApproval{}
	for i, raw := range [][]byte{had, has} {
		narrowed := &ProgramStandingNarrowed{}
		if programActionDecode(raw, narrowed) != nil {
			return true
		}
		scopes[i] = narrowed.over(&ProgramStandingApproval{})
	}
	return len(ProgramStandingWidens(scopes[0], scopes[1])) != 0
}

// Where a person's change of was stands among others of the same version, the least first, and whether it can stand before
// another at all.
func (self *programScheduleVersion) rank(was *protocol.ProgramScheduleBody) (int, bool) {
	is := self.body
	if !bytes.Equal(was.GetScheduleId(), is.GetScheduleId()) || !bytes.Equal(was.GetProgramId(), is.GetProgramId()) {
		return 0, false
	}
	if is.GetState() == programScheduleStateOff {
		return 0, true
	}
	under := was.GetState() != programScheduleStateOff && bytes.Equal(was.GetApprovalId(), is.GetApprovalId()) &&
		was.GetTrigger() == is.GetTrigger() && was.GetZone() == is.GetZone() && bytes.Equal(was.GetRunnerSidecarId(), is.GetRunnerSidecarId()) &&
		bytes.Equal(was.GetManifestSha256(), is.GetManifestSha256()) && !programScheduleWidens(was, is)
	switch {
	case under && is.GetState() == programScheduleStatePaused:
		return 1, true
	case under && was.GetState() == programScheduleStateActive:
		return 2, true
	}
	// set going again as it was, or newly approved
	return 3, under || self.approved
}

// Whether this change, which only narrows, lets a run do no more than each change beside it that its person approved anew.
// Terms that can't be read could be wider.
func (self *programScheduleVersion) within(changes []*programScheduleVersion) bool {
	return !slices.ContainsFunc(changes, func(other *programScheduleVersion) bool {
		return other.approved && (self.terms == nil || other.terms == nil || len(ProgramStandingWidens(other.terms, self.terms)) != 0)
	})
}

// The one of several changes that stands, or nil where none can.
func programScheduleStands(entries map[Id]*programScheduleVersion, changes []*programScheduleVersion) *programScheduleVersion {
	var stands *programScheduleVersion
	least := 0
	for _, change := range changes {
		rank, able := change.rank(entries[recordIdOf(change.body.GetReplaces())].body)
		if rank == 2 && !change.within(changes) {
			// the approval beside it may be the narrower one, so neither goes before the other
			rank = 3
		}
		if able && (stands == nil || cmp.Or(cmp.Compare(rank, least), cmp.Compare(change.pushTimeMillis, stands.pushTimeMillis),
			change.entryId.Cmp(stands.entryId)) < 0) {
			stands, least = change, rank
		}
	}
	return stands
}

// Each schedule's line, oldest first, and the versions that others overtook; see the file header. A history that this can't
// settle comes back as it is, and heads refuses it.
func programScheduleOneLine(line []*programScheduleVersion) (ordered []*programScheduleVersion, overtaken []*programScheduleVersion) {
	entries := map[Id]*programScheduleVersion{}
	followers := map[Id][]*programScheduleVersion{}
	branches := false
	for _, version := range line {
		if version.body == nil || entries[version.entryId] != nil {
			return line, nil
		}
		entries[version.entryId] = version
		replaced := recordIdOf(version.body.GetReplaces())
		followers[replaced] = append(followers[replaced], version)
		branches = branches || replaced != (Id{}) && 1 < len(followers[replaced])
	}
	if !branches {
		return line, nil
	}
	for _, first := range followers[Id{}] {
		chain := []*programScheduleVersion{first}
		for len(chain) <= len(line) {
			previous := chain[len(chain)-1]
			var ran *programScheduleVersion
			changes := []*programScheduleVersion{}
			for _, version := range followers[previous.entryId] {
				switch {
				case !programRunnerWrote(previous, version):
					if version.enclaveWriter {
						return line, nil
					}
					changes = append(changes, version)
				case ran != nil:
					return line, nil
				default:
					ran = version
				}
			}
			if ran != nil {
				followers[ran.entryId] = append(slices.Clone(followers[ran.entryId]), changes...)
				chain = append(chain, ran)
				continue
			}
			if len(changes) == 0 {
				break
			}
			change := changes[0]
			if 1 < len(changes) {
				change = programScheduleStands(entries, changes)
			}
			for rest := changes; 0 < len(rest); rest = rest[1:] {
				if rest[0] != change {
					overtaken = append(overtaken, rest[0])
					rest = append(slices.Clone(rest), followers[rest[0].entryId]...)
				}
			}
			if change == nil {
				break
			}
			read := recordIdOf(change.body.GetReplaces())
			for previous.entryId != read && !bytes.Equal(change.body.GetRunnerSidecarId(), previous.body.GetRunnerSidecarId()) {
				overtaken = append(overtaken, previous)
				chain = chain[:len(chain)-1]
				previous = chain[len(chain)-1]
			}
			if 1 < len(changes) || previous != entries[read] {
				change = change.changedAfter(previous)
			}
			chain = append(chain, change)
		}
		ordered = append(ordered, chain...)
	}
	if len(ordered)+len(overtaken) != len(line) {
		// a version whose predecessor is missing, or a circle
		return line, nil
	}
	return ordered, overtaken
}

// Marks each version that its person approved as it reads: the log holds the request of the device that wrote it, for the very
// action its header names, and that person's own signed yes. Every version under such an approval gets the terms that it leaves
// of it. Only versions beside others are asked for it; a run's start asks for its own (ProgramStanding.Check). The reader's
// lock is held.
func programScheduleApprovals(auth RecordAuthView, log *recordReadLog, versions []*programScheduleVersion) {
	replaced := map[Id]bool{}
	branches := false
	for _, version := range versions {
		if prior := recordIdOf(version.body.GetReplaces()); prior != (Id{}) {
			branches = branches || replaced[prior]
			replaced[prior] = true
		}
	}
	if !branches || auth == nil {
		return
	}
	requests := map[Id][]*StoredApprovalRequest{}
	answers := map[Id][]*RecordReadEntry{}
	for _, entry := range log.ordered {
		if !templateHealthReads(entry) {
			continue
		}
		switch entry.Kind() {
		case RecordKindApproval:
			if request, err := ParseStoredApprovalRequest(entry.Body); err == nil {
				requests[request.ApprovalId()] = append(requests[request.ApprovalId()], request)
			}
		case RecordKindApprovalDecision:
			if id, ok := recordAnswerApprovalId(entry); ok {
				answers[id] = append(answers[id], entry)
			}
		}
	}
	agreed := map[Id]*ProgramStandingApproval{}
	for _, version := range versions {
		if version.body == nil || version.enclaveWriter || len(version.actionId) != sha256.Size {
			continue
		}
		id := recordIdOf(version.body.GetApprovalId())
		version.approved = slices.ContainsFunc(requests[id], func(request *StoredApprovalRequest) bool {
			terms := version.asked(request)
			if terms == nil || !slices.ContainsFunc(answers[id], func(answer *RecordReadEntry) bool {
				return programScheduleYes(auth, request, answer)
			}) {
				return false
			}
			agreed[id] = terms
			return true
		})
	}
	for _, version := range versions {
		if version.body == nil || version.enclaveWriter {
			continue
		}
		id := recordIdOf(version.body.GetApprovalId())
		if terms := agreed[id]; terms != nil {
			if left, err := ProgramStandingEffective(id, terms, version.body, nil); err == nil {
				version.terms = left
			}
		}
	}
}

// What request asks for where it is this version's own, else nil: its writer's, for the action its header names, whose terms
// it says.
func (self *programScheduleVersion) asked(request *StoredApprovalRequest) *ProgramStandingApproval {
	action := ApprovalActionId(request.ApprovalId(), request.Action.Bytes)
	if !bytes.Equal(self.actionId, action[:]) || recordIdOf(request.Request.GetRequesterSidecarId()) != self.writer {
		return nil
	}
	terms, err := ParseProgramScheduleAction(request.Action.Bytes, nil)
	if err != nil {
		return nil
	}
	if _, err := ProgramStandingEffective(request.ApprovalId(), terms, self.body, nil); err != nil {
		return nil
	}
	return terms
}

// Whether answer is the signed yes to request of the member whose device asked, by the policy as answer reached the log: a
// device that is taken out later takes back no yes.
func programScheduleYes(auth RecordAuthView, request *StoredApprovalRequest, answer *RecordReadEntry) bool {
	var first *RecordEntryCopy
	for _, held := range answer.Copies {
		if first == nil || held.TimeMillis < first.TimeMillis {
			first = held
		}
	}
	if first != nil {
		if then, err := auth.At(first.AuthPin); err == nil {
			auth = then
		}
	}
	config, ok := auth.(*configRecordAuth)
	if !ok {
		return false
	}
	states, err := NewConfigApprovalStates(config.state, false, nil)
	if err != nil {
		return false
	}
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	member, ok := auth.Member(requester)
	if !ok {
		return false
	}
	decision, err := ParseStoredApprovalDecision(answer.Body)
	if err != nil || !decision.Binds(request) || protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE ||
		recordIdOf(decision.Decision.GetRequesterSidecarId()) != requester || recordIdOf(decision.Decision.GetApproverMemberId()) != member {
		return false
	}
	switch protocol.ApprovalChannel(decision.Decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		return approvalVerifyDecision(decision, states, requester) == nil
	}
	return false
}
