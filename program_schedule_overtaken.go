//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"cmp"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether two versions leave a schedule alike, whatever approval each stands under. One that is off does nothing, so the
// rest of it doesn't count.
func programScheduleSaysSame(one, other *protocol.ProgramScheduleBody) bool {
	return one.GetState() == other.GetState() && (one.GetState() == programScheduleStateOff ||
		one.GetTrigger() == other.GetTrigger() && one.GetZone() == other.GetZone() &&
			bytes.Equal(one.GetRunnerSidecarId(), other.GetRunnerSidecarId()) && bytes.Equal(one.GetManifestSha256(), other.GetManifestSha256()) &&
			one.GetCatchUpMinutes() == other.GetCatchUpMinutes() && one.GetPauseLimitMinutes() == other.GetPauseLimitMinutes() &&
			bytes.Equal(one.GetNarrowedScopeJson(), other.GetNarrowedScopeJson()))
}

// What deviceId is told of each schedule whose last change from there is in no line, because another device's stands
// (programScheduleOneLine): until deviceId changes the schedule again, or somebody does who had read both changes. Where the
// schedule is as that change left it, there is nothing to tell.
func (self *programScheduleCatalog) overtakenChanges(deviceId Id, heads map[Id]*programScheduleVersion) map[Id]*ProgramScheduleOvertaken {
	told := map[Id]*ProgramScheduleOvertaken{}
	line, _, overtaken := self.lines()
	if len(overtaken) == 0 {
		return told
	}
	// as they were written: the line's own copies stand after what a runner wrote
	entries := map[Id]*programScheduleVersion{}
	for _, version := range self.versions {
		if held := entries[version.entryId]; held == nil || held.unchecked {
			entries[version.entryId] = version
		}
	}
	changed := func(version *programScheduleVersion) bool {
		previous := entries[recordIdOf(version.body.GetReplaces())]
		return previous != nil && !programRunnerWrote(previous, version)
	}
	left := map[Id]bool{}
	last := map[Id]*programScheduleVersion{}
	for _, version := range overtaken {
		left[version.entryId] = true
		schedule := recordIdOf(version.body.GetScheduleId())
		if held := last[schedule]; version.writer == deviceId && changed(entries[version.entryId]) &&
			(held == nil || cmp.Or(cmp.Compare(held.writtenMillis, version.writtenMillis), held.entryId.Cmp(version.entryId)) < 0) {
			last[schedule] = version
		}
	}
	for schedule, change := range last {
		// the version that both devices had read
		read := recordIdOf(change.body.GetReplaces())
		for left[read] {
			left[read] = false
			read = recordIdOf(entries[read].body.GetReplaces())
		}
		var stands *programScheduleVersion
		since, settled := false, false
		for _, version := range line {
			version = entries[version.entryId]
			switch {
			case recordIdOf(version.body.GetScheduleId()) != schedule:
			case version.entryId == read:
				since = true
			case !since || !changed(version):
			case stands == nil:
				stands, settled = version, version.writer == deviceId
			default:
				settled = settled || version.writer == deviceId || change.pushTimeMillis <= entries[recordIdOf(version.body.GetReplaces())].pushTimeMillis
			}
		}
		head := heads[schedule]
		if settled || head == nil || head.body.GetState() == programScheduleStateOff && programScheduleSaysSame(head.body, change.body) ||
			stands != nil && programScheduleSaysSame(stands.body, change.body) {
			continue
		}
		told[schedule] = &ProgramScheduleOvertaken{Time: time.UnixMilli(change.writtenMillis).UTC()}
		if stands != nil {
			told[schedule].Device = stands.writer.String()
		}
	}
	return told
}
