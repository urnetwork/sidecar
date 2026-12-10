package evsservice

import (
	"bytes"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Reestablishes a whole move's earlier verified generation floor from the signed forms and exact ladders that
// traveled with its authorization log. An ordinary form may follow a moved form, so the newest alone is not enough.
func (self *EvsEngine) wholeMigrationGkmFloor(request *EvsRequest, arrival *protocol.EvsRepoObject) (uint64, error) {
	prefix := evsGkmFormPrefix(request.RepoId)
	var floor uint64
	var view sidecar.GkmAuthView
	notReady := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY, "a prior carried GKM ladder did not verify")
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ShredListPageCount)
		if err != nil {
			return 0, err
		}
		if more && len(infos) == 0 {
			return 0, sidecar.ErrEvsRepoInvalid
		}
		for _, info := range infos {
			if !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				return 0, sidecar.ErrEvsRepoInvalid
			}
			after = info.Key
			form, raw, err := evsReadGroupForm(request.Ctx, request.Cluster, request.RepoId, info.Key, self.settings.GenerationRecordMaxByteCount)
			if err != nil {
				return 0, err
			}
			if form == nil {
				return 0, sidecar.ErrEvsRepoInvalid
			}
			if len(form.GetMoved()) == 0 {
				continue
			}
			if view == nil {
				if self.deps.GateViews == nil {
					return 0, sidecar.ErrEvsNoConfig
				}
				var answer EvsAuthAnswer
				view, answer = self.deps.GateViews.View(networkIdOf(request.Principal))
				if answer != EvsAuthAllowed || view == nil {
					return 0, sidecar.ErrEvsNoConfig
				}
			}
			verified, move, err := sidecar.GkmVerifyMovedGroupForm(view, request.RepoId, raw)
			if err != nil || bytes.Equal(move.MigrationId.Bytes(), arrival.GetMigrationId()) {
				return 0, notReady
			}
			generation, err := self.checkMovedGenerationLadder(request, verified)
			if err != nil {
				return 0, err
			}
			if generation == 0 {
				return 0, notReady
			}
			floor = max(floor, generation)
		}
		if !more {
			break
		}
	}
	if floor < arrival.GetMovedGkmFloor() {
		return 0, notReady
	}
	return floor, nil
}
