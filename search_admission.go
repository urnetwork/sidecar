//go:build !ios_extension

// What a tool call's caller may learn of (§16.10's mail search and secrets rows; QD-673, QD-1696): a document the call
// may not name is as if the search had not found it, in the counts too, since a count that moved with the query would
// tell a caller what a document it may not see says. The search asks before it counts:
//
//	row  by the document's repo, kind and whole path, before its row is masked or checked: mail while the person's
//	     mcp_mail switch is off, and what MCP's guard refuses
//	hit  by the exact version, once the query holds in it, or once it is masked: what a measured container's held view
//	     leaves out. It reads that view, so it has the call's time and not a page's, and a call that ends first said
//	     nothing of the hit: the next page asks again
//
// The tools ask both again of every hit they return, since a hit may wait for a later page.

package sidecar

import (
	"context"
	"errors"
)

// The call ended before its caller's view of a hit answered, so nothing says that the caller may not learn of it.
var errSearchAdmissionEnded = errors.New("search: the call ended before the view of a hit answered")

// What one call admits; a nil member admits everything.
type searchAdmission struct {
	row func(repoId Id, docKind int, path string) bool
	hit func(ctx context.Context, hit *SearchHitRef) bool
}

// What a ranked candidate's search admits, nil for a search that answers no tool call.
type searchRankAdmission interface {
	admitsRow(repoId Id, docKind int, path string) bool
	// errSearchAdmissionEnded where the call ended first.
	admitsHit(hit *searchRankedHit) (bool, error)
}

var _ searchRankAdmission = (*searchEngineStream)(nil)

// The admission of a call that leaves mail out where excludeMail, and what admit and visible refuse.
func newSearchAdmission(excludeMail bool, admit func(repoId Id, path string) bool, visible func(ctx context.Context, hit *SearchHitRef) bool) *searchAdmission {
	return &searchAdmission{
		row: func(repoId Id, docKind int, path string) bool {
			if excludeMail && searchDocumentIsMail(docKind, path) {
				return false
			}
			return admit == nil || admit(repoId, path)
		},
		hit: visible,
	}
}

// Whether a document is mail, by its kind or by an m/ message's path, whichever says so.
func searchDocumentIsMail(docKind int, path string) bool {
	_, _, message := ParseMailMessagePath(path)
	return docKind == int(IndexDocMail) || message
}

// Sets what the pages from now on admit: the call's, a cursor's page taking its own call's.
func (self *searchEngineStream) setAdmission(admission *searchAdmission) {
	self.pageLock.Lock()
	defer self.pageLock.Unlock()
	self.admission = admission
}

// Asked by a page, under pageLock.
func (self *searchEngineStream) admitsRow(repoId Id, docKind int, path string) bool {
	return self.admission == nil || self.admission.row == nil || self.admission.row(repoId, docKind, path)
}

// Asked by a page, under pageLock.
func (self *searchEngineStream) admitsHit(hit *searchRankedHit) (bool, error) {
	if self.admission == nil || self.admission.hit == nil {
		return true, nil
	}
	if self.admission.hit(self.callCtx, &SearchHitRef{
		RepoId: hit.repoId, RefId: hit.refId, RefName: self.refNames[[2]Id{hit.repoId, hit.refId}],
		Path: hit.row.locator, Version: hit.version, DocKey: hit.key, DocKind: int(hit.row.docKind),
	}) {
		return true, nil
	}
	if self.callCtx.Err() != nil {
		return false, errSearchAdmissionEnded
	}
	return false, nil
}
