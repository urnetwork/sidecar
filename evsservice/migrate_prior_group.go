package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Checks a whole move's exact source generation floor against the signed forms and exact ladders that
// traveled with its authorization log. An ordinary form may follow a moved form, so the newest alone is not enough.
func (self *EvsEngine) checkWholeMigrationGkmFloor(request *EvsRequest, arrival *protocol.EvsRepoObject) error {
	prefix := evsGkmFormPrefix(request.RepoId)
	var floor uint64
	var view sidecar.GkmAuthView
	notReady := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY, "a prior carried GKM ladder did not verify")
	forms := sidecar.NewGkmWholeFormsInventory(request.RepoId)
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ShredListPageCount)
		if err != nil {
			return err
		}
		if more && len(infos) == 0 {
			return sidecar.ErrEvsRepoInvalid
		}
		for _, info := range infos {
			if !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				return sidecar.ErrEvsRepoInvalid
			}
			after = info.Key
			form, raw, err := evsReadGroupForm(request.Ctx, request.Cluster, request.RepoId, info.Key, self.settings.GenerationRecordMaxByteCount)
			if err != nil {
				return err
			}
			if form == nil {
				return sidecar.ErrEvsRepoInvalid
			}
			if err := forms.Add(info.Key, sha256.Sum256(raw)); err != nil {
				return notReady
			}
			if len(form.GetMoved()) == 0 {
				continue
			}
			if view == nil {
				if self.deps.GateViews == nil {
					return sidecar.ErrEvsNoConfig
				}
				var answer EvsAuthAnswer
				view, answer = self.deps.GateViews.View(networkIdOf(request.Principal))
				if answer != EvsAuthAllowed || view == nil {
					return sidecar.ErrEvsNoConfig
				}
			}
			// an earlier merge's form, whose signer may be gone by now and its pin with the log before a base: the source
			// took it while the signer might sign one, and the arrival is bound to the source's exact forms
			facts, err := sidecar.GkmVerifyGroupForm(view, request.RepoId, raw)
			if errors.Is(err, sidecar.ErrGkmAuthAhead) {
				// the log that came along is not all here yet: asked again shortly
				return err
			}
			if err != nil || facts.Moved == nil || bytes.Equal(facts.Moved.MigrationId.Bytes(), arrival.GetMigrationId()) {
				return notReady
			}
			generation, err := self.checkMovedGenerationLadder(request, form)
			if err != nil {
				return err
			}
			if generation == 0 {
				return notReady
			}
			floor = max(floor, generation)
		}
		if !more {
			break
		}
	}
	if floor != arrival.GetMovedGkmFloor() || !bytes.Equal(arrival.GetMigrationGroupForms(), forms.Bytes()) {
		return notReady
	}
	return nil
}
