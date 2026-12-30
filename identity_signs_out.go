// What letting a browser in does besides (§7.10's stale row): it signs out the member's browsers that were closed for
// stale_leaf_days. The person who lets it in is told so before their yes, by name and last use, and exactly the ones they
// were told of are signed out:
//
//	read      AdmissionSignsOut says it beside the items (as AdmissionClaims says what a request claims), and
//	          BrowserAdmissionPreview.SignsOut on the way that starts at the browser's id
//	told      what asks for the yes hands back the browsers it showed, WithSignsOutShown on the decision's context
//	signed    as the act is built, the list is made anew. The same browsers: the act revokes them. Another list, or one
//	          that can't be read now and wasn't empty: ErrSidecarSignsOutChanged, nothing is signed, and it is shown again
//
// A yes that says nothing of what it was shown signs nobody out. A browser that runs again between the yes and the post is
// left alone (recheckStaleRevocation): fewer may go than were named, never others.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"time"
)

// The browsers that letting one in signs out are no longer the ones that the person was shown, so nothing was signed: they
// are shown the list as it is now, and decide again.
var ErrSidecarSignsOutChanged = errors.New("the browsers that this signs out are not the ones that were shown, so nothing was decided: look at it again")

// A browser that letting another in signs out.
type SidecarSignedOutBrowser struct {
	SidecarId Id `json:"sidecar_id"`
	// Its name where it is this device's own member's, "" for none known and for anybody else's, whose names are another
	// person's words.
	Name string `json:"name,omitempty"`
	// When it last ran, unix milliseconds.
	LastUseMs int64 `json:"last_use_ms"`
}

// What letting a browser in signs out: at least one browser, the one closed for the longest first.
type SidecarSignsOut struct {
	Browsers []SidecarSignedOutBrowser `json:"browsers"`
	// They were not used for this many days, or more.
	Days int64 `json:"days"`
	// They are this device's own member's.
	Mine bool `json:"mine,omitempty"`
}

// The browsers' ids, none for nil.
func (self *SidecarSignsOut) Ids() []Id {
	ids := []Id{}
	if self != nil {
		for _, browser := range self.Browsers {
			ids = append(ids, browser.SidecarId)
		}
	}
	return ids
}

// The key under which a call's context carries the browsers that the person was told will be signed out.
type sidecarSignsOutShown struct{}

// ctx for a decision whose person was shown that it signs out the browsers of ids, or, with none, that it signs out nobody.
func WithSignsOutShown(ctx context.Context, ids []Id) context.Context {
	return context.WithValue(ctx, sidecarSignsOutShown{}, append([]Id{}, ids...))
}

// The browsers that the decision's person was shown, false where nothing says what they were.
func SignsOutShown(ctx context.Context) ([]Id, bool) {
	ids, told := ctx.Value(sidecarSignsOutShown{}).([]Id)
	return slices.Clone(ids), told
}

// Whether both name the same browsers, in any order.
func sidecarSameBrowsers(a []Id, b []Id) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(id Id) bool { return !slices.Contains(b, id) })
}

// Whether this device's approval of item lets a browser in, which signs out its member's closed ones: an admission that it
// signs itself or proposes, and the member's word for one that an admin let in. Not a signature on another admin's
// proposal, an invited person's first device, or a browser that is let in to one mailbox for a while.
func (self *sidecarApprovalRecord) letsInBrowser(authority SidecarAuthority) bool {
	if self.SidecarId == nil || self.MemberId == nil {
		return false
	}
	switch self.Kind {
	case SidecarApprovalAdmission:
		if self.Join != nil || self.ProposalId != "" {
			return false
		}
		if self.Browser != nil && self.Browser.Mode != BrowserAdmissionPage {
			return self.Browser.Mode == BrowserAdmissionMemberPage
		}
		return sidecarRunsInPage(self.Capabilities)
	case SidecarApprovalAdmissionAlarm:
		admission := authority.Admission(*self.SidecarId)
		return admission != nil && admission.Row != nil && sidecarRunsInPage(admission.Row.GetCapabilities())
	}
	return false
}

// What approving each of items signs out, by approval id: only of those that this device may approve, and none for one that
// signs out nobody. It reads when the browsers last ran where that was not read within WorkerUseReadInterval, and waits no
// longer than AdmissionNameTimeout for it; what isn't read by then is none, and the decision finds out.
func (self *Sidecar) AdmissionSignsOut(ctx context.Context, items []*SidecarApprovalItem) map[Id]*SidecarSignsOut {
	signsOut := map[Id]*SidecarSignsOut{}
	authority := self.authority()
	if authority == nil {
		return signsOut
	}
	for _, item := range items {
		if item == nil || !item.letsInBrowser || !slices.Contains(item.Decisions, SidecarDecisionApprove) {
			continue
		}
		if out := self.signsOut(ctx, authority, *item.MemberId, *item.SidecarId); out != nil {
			signsOut[item.ApprovalId] = out
		}
	}
	return signsOut
}

// What letting admittedId in as memberId's signs out, for the person to read. Nil for nobody.
func (self *Sidecar) signsOut(ctx context.Context, authority SidecarAuthority, memberId Id, admittedId Id) *SidecarSignsOut {
	workerIds := self.pageWorkerIds(authority, memberId, &admittedId)
	if len(workerIds) == 0 {
		return nil
	}
	out := &SidecarSignsOut{}
	if identity := self.currentIdentity(); identity != nil {
		own := authority.Admission(identity.SidecarId)
		out.Mine = own != nil && own.Row.GetRevokedAt() == 0 && own.MemberId == memberId
	}
	names := map[Id]string{}
	if out.Mine {
		names = self.deviceNames()
	}
	for _, use := range self.workerUsesShown(ctx, workerIds) {
		if use.Stale {
			out.Browsers = append(out.Browsers, SidecarSignedOutBrowser{SidecarId: use.WorkerId, Name: names[use.WorkerId], LastUseMs: use.LastChange.UnixMilli()})
			out.Days = use.StaleDays
		}
	}
	if len(out.Browsers) == 0 {
		return nil
	}
	slices.SortFunc(out.Browsers, func(a SidecarSignedOutBrowser, b SidecarSignedOutBrowser) int {
		return cmp.Or(cmp.Compare(a.LastUseMs, b.LastUseMs), bytes.Compare(a.SidecarId.Bytes(), b.SidecarId.Bytes()))
	})
	return out
}

// The ids of memberId's browsers that may be signed out as admittedId is let in: never that one, and never this device
// itself, which runs, whatever gkm says of its key.
func (self *Sidecar) pageWorkerIds(authority SidecarAuthority, memberId Id, admittedId *Id) []Id {
	workerIds := []Id{}
	for _, worker := range sidecarPageWorkers(authority, memberId, admittedId, self.currentIdentity()) {
		workerId, _ := IdFromBytes(worker.Row.GetSidecarId())
		workerIds = append(workerIds, workerId)
	}
	return workerIds
}

// The uses of workerIds as newly read, or as read within WorkerUseReadInterval. None where a read fails or takes longer
// than AdmissionNameTimeout, after which AdmissionNameRetryTimeout passes before the next.
func (self *Sidecar) workerUsesShown(ctx context.Context, workerIds []Id) []SidecarWorkerUse {
	settings, now := self.settings.alarmSettings(), self.clock.Now()
	uses, read, due := func() ([]SidecarWorkerUse, bool, bool) {
		self.workerUses.stateLock.Lock()
		defer self.workerUses.stateLock.Unlock()
		uses := []SidecarWorkerUse{}
		for _, workerId := range workerIds {
			readAt, ok := self.workerUses.readAts[workerId]
			if !ok || settings.WorkerUseReadInterval <= now.Sub(readAt) {
				failedAt := self.workerUses.failedAt
				return nil, false, failedAt.IsZero() || settings.AdmissionNameRetryTimeout <= now.Sub(failedAt)
			}
			if use, ok := self.workerUses.uses[workerId]; ok {
				uses = append(uses, use)
			}
		}
		return uses, true, false
	}()
	if read || !due {
		return uses
	}
	ctx, cancel := context.WithTimeout(ctx, settings.AdmissionNameTimeout)
	defer cancel()
	answer, err := self.readWorkerUses(ctx, workerIds)
	if err != nil {
		self.log.Infof("[identity]which browsers an admission signs out was not read: %s", err)
		self.workerUses.stateLock.Lock()
		defer self.workerUses.stateLock.Unlock()
		self.workerUses.failedAt = now
		return nil
	}
	uses = []SidecarWorkerUse{}
	for _, workerId := range workerIds {
		if use, ok := answer[workerId]; ok {
			uses = append(uses, use)
		}
	}
	return uses
}

// A read at the yes failed, so what was read before is shown to nobody again: the next list is of a new read, or none, and the
// browser gets in with nobody signed out, where the old one would be refused at each yes until it is an hour old.
func (self *Sidecar) forgetWorkerUsesShown() {
	self.workerUses.stateLock.Lock()
	defer self.workerUses.stateLock.Unlock()
	self.workerUses.readAts, self.workerUses.failedAt = nil, time.Time{}
}

// The browsers that the act signs out, of stale, the ones that count as closed now: those that the person was shown, or
// ErrSidecarSignsOutChanged where that is another list.
func (self *Sidecar) signedOut(ctx context.Context, stale []Id) ([]Id, error) {
	shown, told := SignsOutShown(ctx)
	if !told {
		if 0 < len(stale) {
			self.log.Infof("[identity]%d closed browsers stay: nobody was told that this admission signs them out", len(stale))
		}
		return nil, nil
	}
	if !sidecarSameBrowsers(shown, stale) {
		return nil, ErrSidecarSignsOutChanged
	}
	return stale, nil
}

// What a full or a read_only browser that waits at target would sign out, on the way that starts at its id. Nil for a
// browser that is let in already, which nothing is signed for.
func (self *Sidecar) browserSignsOut(ctx context.Context, target Id, memberId Id, terms *BrowserAdmissionTerms) *SidecarSignsOut {
	authority := self.authority()
	if authority == nil || terms.Mode != BrowserAdmissionPage && terms.Mode != BrowserAdmissionMemberPage {
		return nil
	}
	if existing := authority.Admission(target); existing != nil && existing.Row.GetOwnerConfirmedAt() != 0 && authority.Consented(target, memberId) {
		return nil
	}
	return self.signsOut(ctx, authority, memberId, target)
}
