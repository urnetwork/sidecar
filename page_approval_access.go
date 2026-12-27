//go:build !ios_extension

package sidecar

// page_approval_access.go -- a teammate's request for a repo (§16.11) among an open page's cards: read, confirmed and
// decided as the page's other cards are, over the directory's own Decide, whose checks it adds to and never replaces.
// The person may give less time than was asked, never more, and no other access than was asked. An approval takes the
// browser's key, so a page that holds none offers a denial alone and says how a key is added; a denial takes none.

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// The approval item kind of §16.11's requests, beside SidecarApprovalRequest.
const SidecarApprovalAccessRequest = "access_request"

// What a teammate's request for a repo asks, by name where the network has one. ProjectName and Reason are what people
// wrote.
type PageApprovalAccess struct {
	RepoId      string `json:"repo_id"`
	ProjectName string `json:"project_name,omitempty"`
	// who asks, and their device; the access is for all of the person's devices, or with OneDevice for that one
	MemberId   string `json:"member_id,omitempty"`
	PersonName string `json:"person_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Subject    string `json:"subject"`
	OneDevice  bool   `json:"one_device,omitempty"`
	// reader, writer or deposit, until AskedUntilMillis, 0 for until it is taken back
	Access           string `json:"access"`
	AskedUntilMillis int64  `json:"asked_until_millis,omitempty"`
	// until when it can be answered
	AnswerUntilMillis int64  `json:"answer_until_millis"`
	FiledBy           string `json:"filed_by"`
	Tainted           bool   `json:"tainted,omitempty"`
	Reason            string `json:"reason,omitempty"`
	// the access by name that stands there already, which an approval replaces: "" for none, 0 for no end
	StandsAccess      string `json:"stands_access,omitempty"`
	StandsUntilMillis int64  `json:"stands_until_millis,omitempty"`
}

// One request for access that this device decides.
type PendingAccessRequest struct {
	RequestId          Id
	RequesterSidecarId Id
	Access             *PageApprovalAccess
	// What the key origin's sheet says of it (accessRequestFacts), nil for one that this device can't say.
	Facts []*ApprovalLine
}

// The requests for access as the channel reads and decides them.
type pageAccessHost interface {
	// those that this device decides now; none where the network has no directory or cannot be read
	pending(ctx context.Context) []*PendingAccessRequest
	decide(ctx context.Context, args *DirectoryDecideArgs) error
}

// The cards of the requests for access that wait for this device.
func (self *PageApprovalChannel) accessItems(ctx context.Context) []PageApprovalItem {
	if self.access == nil {
		return nil
	}
	_, presenceState := self.presenceState()
	items := []PageApprovalItem{}
	for _, request := range self.access.pending(ctx) {
		item := PageApprovalItem{Id: request.RequestId.String(), Kind: SidecarApprovalAccessRequest,
			SidecarId: request.RequesterSidecarId.String(), MemberId: request.Access.MemberId, Access: request.Access,
			Facts: request.Facts, Decisions: []string{SidecarDecisionDeny}, Presence: presenceState}
		// nobody approves what the sheet can't say
		if presenceState == PagePresenceReady && len(request.Facts) != 0 {
			item.Decisions = []string{SidecarDecisionApprove, SidecarDecisionDeny}
		}
		items = append(items, item)
	}
	return items
}

// What decides item, whose confirmation the person gave, and what checks after their prompt that it still asks the same.
func (self *PageApprovalChannel) accessRun(item PageApprovalItem, decision PageApprovalDecision) (
	run func(ctx context.Context, check SidecarPresenceCheck) error, recheck func(ctx context.Context) error) {
	run = func(ctx context.Context, check SidecarPresenceCheck) error {
		if decision.Decision == SidecarDecisionApprove && check == nil {
			return fmt.Errorf("%w: a page gives access with the browser's key alone", ErrSidecarActPresence)
		}
		return self.access.decide(ctx, &DirectoryDecideArgs{
			RequestId: decision.ApprovalId, Approve: decision.Decision == SidecarDecisionApprove, Check: check,
			GrantExpiresMillis: pageAccessUntil(item.Access, decision.AccessHours, clockOrReal(self.sidecar.clock).Now()),
		})
	}
	recheck = func(ctx context.Context) error {
		requests := self.access.pending(ctx)
		i := slices.IndexFunc(requests, func(request *PendingAccessRequest) bool { return request.RequestId == decision.ApprovalId })
		if i < 0 || pageApprovalDigest(requests[i].Access) != pageApprovalDigest(item.Access) || pageApprovalDigest(requests[i].Facts) != pageApprovalDigest(item.Facts) {
			return ErrSidecarApprovalUnknown
		}
		return nil
	}
	return run, recheck
}

// When access given for hours ends, 0 for as was asked: hours 0, or more than is left of what was asked.
func pageAccessUntil(access *PageApprovalAccess, hours int64, now time.Time) int64 {
	if hours == 0 {
		return 0
	}
	untilMillis := now.Add(time.Duration(hours) * time.Hour).UnixMilli()
	if access.AskedUntilMillis != 0 && access.AskedUntilMillis <= untilMillis {
		return 0
	}
	return untilMillis
}

// The most hours that a page may name, a year's: more is no number of hours to give access for.
const pageAccessHoursMax = 366 * 24

// Whether the decision's hours are ones that item can take.
func pageAccessHoursValid(item PageApprovalItem, decision PageApprovalDecision) bool {
	return decision.AccessHours == 0 ||
		item.Access != nil && decision.Decision == SidecarDecisionApprove && 0 < decision.AccessHours && decision.AccessHours <= pageAccessHoursMax
}
