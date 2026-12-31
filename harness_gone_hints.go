//go:build !ios_extension && !sidecar_http

// When what is gone from a file is told, and in which words (DESIGN-COMPUTE §31.5). A run that was asked for what a file used
// to say does several things to it before it is done, and takes a file whose answer says nothing for one that lacks nothing:
//
//	when   beside each change of the file and with each answer that shows it, until the lines are back
//	words  the file it is about comes first, since the lines around it may be another's
//	drafts what the agent wrote itself doesn't count among the last versions, or its own changes would hide the older ones

package sidecar

import (
	"context"
	"fmt"
	"strconv"
)

// How many of an agent's own versions of a file are looked through for those before them.
const harnessOwnVersionCount = 20

// A file's versions from one on, the newest first: as many as count, those aside that the agent wrote itself.
func (self *harnessQuietLook) lastVersions(ctx context.Context, place harnessShellPlace, from uint64, agentId Id, check func(text string) string, count int) []*harnessFileVersion {
	versions, othersCount := []*harnessFileVersion{}, 0
	for version := from; 0 < version && othersCount < count && len(versions) < harnessOwnVersionCount+count; version -= 1 {
		older := self.versionOwn(ctx, place, version, agentId, check)
		if versions = append(versions, older); older.isAbsent {
			break
		}
		if !older.isOwn {
			othersCount += 1
		}
	}
	return versions
}

// The line beside a change of the file, none where nothing is gone from it.
func (self *harnessOlderText) stillSaid(name string) []string {
	if self == nil || self.still == "" {
		return []string{}
	}
	return []string{harnessShownName(name) + ": " + self.still}
}

// Whether an answer that shows the file has nothing more to say of it. isFollowed is whether the run read the version that
// self leads to, which brings no line back.
func (self *harnessOlderText) isDone(isFollowed bool) bool {
	return isFollowed && self.lostVersion == 0
}

// What is said of a line that was searched for, that an older version of the file has and the file itself hasn't. more is
// where the line stood and what went with it.
func harnessGoneSaid(name string, version uint64, line string, more string) string {
	return fmt.Sprintf("%s had %s%s at version %d, which isn't in it any more. That version: ur evs read %s --version %d", harnessShownName(name), strconv.Quote(line), more, version, harnessNoteWord(name), version)
}
