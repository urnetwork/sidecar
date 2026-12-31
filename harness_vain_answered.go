//go:build !ios_extension && !sidecar_http

package sidecar

import "slices"

// Whether a search by a name that no file has found what it looked for all the same: one of the files that it went through
// holds each of its words, and the answer shows it (harness_near.go). Such a search isn't in vain, and nothing is said of where
// it didn't look, neither beside it nor as the run ends (harness_unsearched.go): a run that had read its file there was told
// that its search found nothing, and spent a turn on it.
func (self *harnessNearSearch) isAnswered() bool {
	if !self.search.Names || self.inside == nil || len(self.words) == 0 {
		return false
	}
	all := uint64(1)<<len(self.words) - 1
	return slices.ContainsFunc(self.inside.files, func(file *harnessNearFile) bool { return file.held == all })
}
