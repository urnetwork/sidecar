// pinned=1 on §10.14's gen, epochs and drop-key reads (§10.6's reads of a repo on the move; owner decision 816): the
// asker holds a pin the plain read answered without, and judges by this answer whether the store rolled back. A move
// shows the same absence from two honest stores: the source frees the group's objects while its GroupForms still
// resolve the group, and the destination resolves it from the first forms on, before the generations land. So a
// pinned read is answered only over a repo gkm holds whole, both before and after the read, and 503 otherwise, which
// says nothing of the pin.

package gkmservice

import (
	"errors"
	"net/url"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the read is a pinned one, and false once it has answered 400 for any other value.
func (self *GkmRequest) pinnedRead(query url.Values) (bool, bool) {
	return self.readFlag(query, "pinned")
}

// Whether the query sets name, whose one value is 1, and false once it has answered 400 for any other value.
func (self *GkmRequest) readFlag(query url.Values, name string) (bool, bool) {
	values := query[name]
	switch {
	case len(values) == 0:
		return false, true
	case len(values) == 1 && values[0] == "1":
		return true, true
	}
	self.BadRequest()
	return false, false
}

// Whether repo/, read past the cache, is in a state in which this store holds every gkm object of the repo. A pinned
// read asks before its listing, for an arrival that ends under it, and after it, for a source freed under it. false
// once it has answered 503.
func (self *GkmRequest) checkRepoWhole() bool {
	object, err := self.engine.repos.readFresh(self.Ctx, self.Cluster, self.RepoId)
	if err != nil {
		if errors.Is(err, errGkmStoreFault) {
			self.engine.alarm("repo_invalid", err)
		}
		self.Unavailable()
		return false
	}
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE,
		protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_MOVING:
		return true
	}
	self.Unavailable()
	return false
}

// The repo's newest form for a drop-key read, past the cache for a pinned one, which the forms of an arrival outlive.
func (self *GkmEngine) dropKeyForm(request *GkmRequest, pinned bool) (*gkmForm, error) {
	if pinned {
		return readGkmLatestForm(request.Ctx, request.Cluster, request.RepoId, self.settings, self.settings.ObjectMaxByteCount)
	}
	return self.forms.latest(request.Ctx, request.Cluster, request.RepoId)
}
