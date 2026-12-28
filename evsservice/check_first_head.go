// The network's first config head (§7.9's bootstrap; QD-824): the one push whose bytes the network's log fixes before evs
// sees it. Base 1 names its chain value, which covers the repo, the ref, the push id and the whole statement, so its
// device can neither sign it again under a new time nor put another in its place. A set-up that was held up between base 1
// and this push, by a phone put away or a network that was gone, would otherwise never finish: 5b would refuse the push
// for its age on every try. So while the config repo has no head, evs takes the push its state's base names whatever its
// time says, and a refusal the head still records of it stands only until it lapses, since no other push may follow it.

package evsservice

import (
	"bytes"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authorization state that holds the newest base it was read from, as sidecar.ConfigState does.
type authBaseView interface {
	Base() *bridge.ProjectionHeader
}

// Whether view's push is the first config head that the network's base names. A view that says too little for it says no.
func firstHeadNamed(view *PushView) bool {
	push := view.Statement.Push
	if view.Stage != PushStageOnePart || view.Repo.GetKind() != protocol.RepoKind_REPO_KIND_CONFIG || view.headExists() ||
		push.GetBaseVersion() != 0 || view.BaseChain == nil {
		return false
	}
	state, ok := view.Auth.(authBaseView)
	if !ok {
		return false
	}
	base := state.Base()
	pushId, err := sidecar.IdFromBytes(push.GetPushId())
	if err != nil || base.GetConfigVersion() != 1 {
		return false
	}
	chain := sidecar.EvsChainNext(*view.BaseChain, pushId, view.Statement.Sha256)
	return bytes.Equal(base.GetConfigHeadSha256(), chain[:])
}

// Whether the push goes on past refusal, which the head records of it: see the file header.
func (self *pushAttempt) outlastsRefusal(refusal *sidecar.EvsRefusal) bool {
	return self.reads != nil && self.reads.view != nil && refusal.LapsedAt(self.engine.clock.Now().UnixMilli()) && firstHeadNamed(self.reads.view)
}
