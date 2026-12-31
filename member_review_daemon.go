//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A member's reviews over ur daemon (DESIGN-UI.md's approvals and account screens), for an app that has no core of its
// own: the reviews an app with one opens in process, each held here for the session that opened it, since a review pins
// what the person was shown and an act on it is refused once any of that moved.
//
//	member.review.pending                    the authority cards waiting for this member, and each source's coverage
//	member.review.network_disclosures        the texts an Owner or Admin can acknowledge for the network
//	member.review.network_disclosures.ack    that acknowledgment, of exactly the text shown
//	member.review.personal_disclosures       the member's own disclosures
//	member.review.personal_disclosures.open  that the person opened a text whole, which ends its changed mark
//	member.review.personal_disclosures.ack   the person's acknowledgment of exactly the text shown
//	member.review.auto_approvals             a proposed mode of automatic approvals, beside the stored one
//	member.review.auto_approvals.set         the proposed mode saved, where nothing it was reviewed on moved
//	member.review.devices                    the member's own devices on their verified admissions (member_device_scope.go)
//	member.review.devices.list               the devices as they now stand, a review of its own
//	member.review.devices.preview            what revoking one device of that list would do, a review of its own
//	member.review.current                    whether a review still stands, which an app asks before showing it again
//
// An opening names the network, the device, its generation and the member, and is refused unless all four are the
// daemon's own signed enrollment: an app signed in as someone else opens nothing. Every call comes from control mode,
// from no agent's session and from no process under a harness, the closed reading where the caller cannot be named. An
// act is a Confirm method, names its review and carries the shown text's id, version, revision and locale; the review
// checks them, the enrollment, the signed config and the policy again before it signs, as it does in process. A review
// belongs to its session: another session's id names nothing, and the session's end drops it.
//
// The app checks its own sign-in around each call (the sdk's sidecar_disclosure_sign_in.go): the daemon never sees it.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// What the reviews' host may set.
type MemberReviewDaemonArgs struct {
	// Whether the call's process runs under a harness, true where it cannot be named. Nil asks the call's own network.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// The reviews one session holds, the longest unused dropped past it. 0 takes 32: a screen holds a few.
	SessionReviewCount int
}

const defaultMemberReviewSessionCount = 32

const (
	// How long a person's one act waits for a member scope that says busy, and between two looks. Locks are held for an
	// instant, and an app that hears busy could only have the person tap again.
	memberReviewScopeBusyWait  = 2 * time.Second
	memberReviewScopeBusyPause = 20 * time.Millisecond
)

// One session's open reviews, the longest unused first.
type memberReviewSession struct {
	reviewIds []Id
	idReviews map[Id]*memberReview
}

// One open review: what it is current by, and the value of its kind.
type memberReview struct {
	sidecar  *Sidecar
	current  func(ctx context.Context) error
	network  *ComputeNetworkDisclosureReview
	personal *ComputePersonalDisclosureReview
	approval *SafetyApprovalSettingsReview
	devices  *MemberDeviceScope
	// a list of devices, each an offer a preview names
	offers *MemberDeviceInventory
}

// The open reviews of every session, and who may open one.
type memberReviewDaemon struct {
	underHarness       func(ctx context.Context, call *DaemonCall) bool
	sessionReviewCount int

	stateLock sync.Mutex
	// by the session's done channel
	sessions map[<-chan struct{}]*memberReviewSession
}

// The reviews' methods of this daemon: a harness of any network it hosts counts as the caller's.
func (self *Daemon) MemberReviewMethods() []*DaemonMethod {
	return MemberReviewDaemonMethods(&MemberReviewDaemonArgs{UnderHarness: programDaemonUnderHarness(self)})
}

// The reviews' methods. Nil args take the defaults.
func MemberReviewDaemonMethods(args *MemberReviewDaemonArgs) []*DaemonMethod {
	if args == nil {
		args = &MemberReviewDaemonArgs{}
	}
	self := &memberReviewDaemon{
		underHarness:       args.UnderHarness,
		sessionReviewCount: args.SessionReviewCount,
		sessions:           map[<-chan struct{}]*memberReviewSession{},
	}
	if self.underHarness == nil {
		self.underHarness = daemonSafetyApprovalUnderHarness
	}
	if self.sessionReviewCount <= 0 {
		self.sessionReviewCount = defaultMemberReviewSessionCount
	}
	return []*DaemonMethod{
		{Name: DaemonMethodMemberReviewPending, Network: true, Handler: self.openPending},
		{Name: DaemonMethodMemberReviewNetworkDisclosures, Network: true, Handler: self.openNetworkDisclosures},
		{Name: DaemonMethodMemberReviewNetworkDisclosuresAck, Network: true, Confirm: true, Handler: self.ackNetworkDisclosure},
		{Name: DaemonMethodMemberReviewPersonalDisclosures, Network: true, Handler: self.openPersonalDisclosures},
		{Name: DaemonMethodMemberReviewPersonalDisclosureOpen, Network: true, Confirm: true,
			Handler: self.personalDisclosureAct((*ComputePersonalDisclosureReview).OpenShown)},
		{Name: DaemonMethodMemberReviewPersonalDisclosureAck, Network: true, Confirm: true,
			Handler: self.personalDisclosureAct((*ComputePersonalDisclosureReview).AckShown)},
		{Name: DaemonMethodMemberReviewAutoApprovals, Network: true, Handler: self.openAutoApprovals},
		{Name: DaemonMethodMemberReviewAutoApprovalsSet, Network: true, Confirm: true, Handler: self.setAutoApprovals},
		{Name: DaemonMethodMemberReviewDevices, Network: true, Handler: self.openDevices},
		{Name: DaemonMethodMemberReviewDevicesList, Network: true, Handler: self.listDevices},
		{Name: DaemonMethodMemberReviewDevicesPreview, Network: true, Handler: self.previewDevice},
		{Name: DaemonMethodMemberReviewCurrent, Network: true, Handler: self.checkCurrent},
	}
}

// Refuses a call that is not the person's own app's.
func (self *memberReviewDaemon) admit(ctx context.Context, call *DaemonCall) error {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil || call.Hello.Agent != "" ||
		call.Hello.fromContainer || call.Sidecar == nil || call.NetworkId == (Id{}) || call.SessionDone == nil ||
		self.underHarness(ctx, call) {
		return ErrMemberReviewPersonOnly
	}
	return nil
}

// The opening's params, once the daemon's own signed enrollment is the one they name.
func (self *memberReviewDaemon) opening(ctx context.Context, call *DaemonCall) (*MemberReviewOpenParams, *MemberTeamScope, error) {
	if err := self.admit(ctx, call); err != nil {
		return nil, nil, err
	}
	params := &MemberReviewOpenParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, nil, err
	}
	scope, err := memberReviewScopeOf(ctx, call, &params.MemberReviewScope)
	if err != nil {
		return nil, nil, err
	}
	return params, scope, nil
}

// The daemon's member scope, where params name exactly its network, device, generation and member. Busy is no answer about
// the member, so it looks again for memberReviewScopeBusyWait; what lasts is refused at once.
func memberReviewScopeOf(ctx context.Context, call *DaemonCall, params *MemberReviewScope) (*MemberTeamScope, error) {
	if !ToolIdNames(params.Network, call.NetworkId) || params.SidecarId == (Id{}) || params.Generation <= 0 || params.MemberId == (Id{}) {
		return nil, ErrMemberTeamScopeRefused
	}
	scope, err := call.Sidecar.captureDaemonMemberTeamScope(ctx, params.MemberId)
	clock := call.Sidecar.settings.ClockOrReal()
	for end := clock.Now().Add(memberReviewScopeBusyWait); errors.Is(err, ErrMemberTeamScopeBusy) && clock.Now().Before(end); {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-clock.After(memberReviewScopeBusyPause):
		}
		scope, err = call.Sidecar.captureDaemonMemberTeamScope(ctx, params.MemberId)
	}
	if err != nil {
		return nil, err
	}
	identity := scope.owner.identity
	if identity.NetworkId != call.NetworkId || identity.SidecarId != params.SidecarId || identity.Generation != params.Generation {
		return nil, ErrMemberTeamScopeRefused
	}
	return scope, nil
}

// Holds review for the call's session and answers its id.
func (self *memberReviewDaemon) hold(call *DaemonCall, review *memberReview) Id {
	reviewId := NewId()
	review.sidecar = call.Sidecar
	opened := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		session, held := self.sessions[call.SessionDone]
		if !held {
			session = &memberReviewSession{idReviews: map[Id]*memberReview{}}
			self.sessions[call.SessionDone] = session
		}
		session.reviewIds = append(session.reviewIds, reviewId)
		session.idReviews[reviewId] = review
		for self.sessionReviewCount < len(session.reviewIds) {
			delete(session.idReviews, session.reviewIds[0])
			session.reviewIds = session.reviewIds[1:]
		}
		return !held
	}()
	if opened {
		go func() {
			<-call.SessionDone
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.sessions, call.SessionDone)
		}()
	}
	return reviewId
}

// The session's review of reviewId on the call's own network.
func (self *memberReviewDaemon) held(call *DaemonCall, reviewId Id) (*memberReview, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if session := self.sessions[call.SessionDone]; session != nil {
		if review := session.idReviews[reviewId]; review != nil && review.sidecar == call.Sidecar {
			i := slices.Index(session.reviewIds, reviewId)
			session.reviewIds = append(slices.Delete(session.reviewIds, i, i+1), reviewId)
			return review, nil
		}
	}
	return nil, ErrMemberReviewChanged
}

// Whether the session that opened a review is still there: a person who left confirms nothing.
func memberReviewSessionOpen(call *DaemonCall) bool {
	select {
	case <-call.SessionDone:
		return false
	default:
		return true
	}
}

// The member's pending approvals, read once and held as they were shown.
func (self *memberReviewDaemon) openPending(ctx context.Context, call *DaemonCall) (any, error) {
	_, scope, err := self.opening(ctx, call)
	if err != nil {
		return nil, err
	}
	pending, err := scope.ReadPendingApprovals(ctx, func() bool { return memberReviewSessionOpen(call) })
	if err != nil {
		return nil, err
	}
	review := &memberReview{current: func(ctx context.Context) error {
		if !pending.Current() {
			return ErrMemberReviewChanged
		}
		return nil
	}}
	return &MemberReviewPendingReply{
		Review:          self.hold(call, review),
		Authority:       pending.Authority,
		AuthorityStatus: pending.AuthorityStatus,
		RecordStatus:    pending.RecordStatus,
		DirectoryStatus: pending.DirectoryStatus,
	}, nil
}

// The network's disclosures, for a member who may acknowledge them.
func (self *memberReviewDaemon) openNetworkDisclosures(ctx context.Context, call *DaemonCall) (any, error) {
	params, _, err := self.opening(ctx, call)
	if err != nil {
		return nil, err
	}
	network, list, err := call.Sidecar.captureNetworkDisclosureReviewFrom(ctx, call.Sidecar.captureDaemonMemberTeamScope,
		call.NetworkId, params.MemberId, params.Generation, params.Locale)
	if err != nil {
		return nil, err
	}
	return &MemberReviewDisclosuresReply{
		Review: self.hold(call, &memberReview{network: network, current: network.Current}),
		List:   list,
	}, nil
}

// The person's own disclosures.
func (self *memberReviewDaemon) openPersonalDisclosures(ctx context.Context, call *DaemonCall) (any, error) {
	params, _, err := self.opening(ctx, call)
	if err != nil {
		return nil, err
	}
	personal, list, err := call.Sidecar.openPersonalDisclosureReviewFrom(ctx, call.Sidecar.captureDaemonMemberTeamScope, &ComputePersonalDisclosureReviewArgs{
		NetworkId:  call.NetworkId,
		MemberId:   params.MemberId,
		Generation: params.Generation,
		Locale:     params.Locale,
		WithSignIn: func(use func() error) error {
			if !memberReviewSessionOpen(call) {
				return ErrMemberReviewChanged
			}
			if use == nil {
				return nil
			}
			return use()
		},
	})
	if err != nil {
		return nil, err
	}
	review := &memberReview{personal: personal, current: func(ctx context.Context) error {
		if !personal.Current() {
			return ErrMemberReviewChanged
		}
		return nil
	}}
	return &MemberReviewDisclosuresReply{Review: self.hold(call, review), List: list}, nil
}

// The automatic approval settings beside the mode the person is about to choose.
func (self *memberReviewDaemon) openAutoApprovals(ctx context.Context, call *DaemonCall) (any, error) {
	params, _, err := self.opening(ctx, call)
	if err != nil {
		return nil, err
	}
	approval, err := call.Sidecar.reviewSafetyApprovalSettingsFrom(ctx, call.Sidecar.safetyApprovalSourceHere(), call.NetworkId, params.MemberId, params.Mode, params.Locale)
	if err != nil {
		return nil, err
	}
	owner := call.Sidecar
	review := &memberReview{approval: approval, current: func(ctx context.Context) error {
		return owner.CheckSafetyApprovalSettingsReviewCurrent(ctx, approval)
	}}
	return &MemberReviewAutoApprovalsReply{Review: self.hold(call, review), View: approval.View()}, nil
}

// A confirmed act's params, from the person's own app.
func (self *memberReviewDaemon) confirmed(ctx context.Context, call *DaemonCall, params any) error {
	if err := self.admit(ctx, call); err != nil {
		return err
	}
	if !call.Confirmed {
		return ErrMemberReviewUnconfirmed
	}
	return decodeDaemonSocketParams(call, params)
}

// The review and exact text a disclosure's act names.
func (self *memberReviewDaemon) shown(ctx context.Context, call *DaemonCall) (*memberReview, ComputeDisclosureShown, error) {
	params := &MemberReviewShownParams{}
	if err := self.confirmed(ctx, call, params); err != nil {
		return nil, ComputeDisclosureShown{}, err
	}
	if params.Id == "" || params.Version == 0 || params.Revision == nil || params.Locale == "" {
		return nil, ComputeDisclosureShown{}, ErrDisclosureChanged
	}
	review, err := self.held(call, params.Review)
	if err != nil {
		return nil, ComputeDisclosureShown{}, err
	}
	return review, ComputeDisclosureShown{Id: params.Id, Version: params.Version, Revision: *params.Revision, Locale: params.Locale}, nil
}

// Records the acknowledgment of exactly the text the review showed.
func (self *memberReviewDaemon) ackNetworkDisclosure(ctx context.Context, call *DaemonCall) (any, error) {
	review, shown, err := self.shown(ctx, call)
	if err != nil {
		return nil, err
	}
	if review.network == nil {
		return nil, ErrMemberReviewChanged
	}
	if _, err := review.network.AckShown(ctx, shown, SidecarActConfirmed, func() bool { return memberReviewSessionOpen(call) }); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}

// Admits an act on a personal disclosure's shown text, and records it.
func (self *memberReviewDaemon) personalDisclosureAct(
	act func(*ComputePersonalDisclosureReview, context.Context, ComputeDisclosureShown, SidecarActOrigin) error,
) func(ctx context.Context, call *DaemonCall) (any, error) {
	return func(ctx context.Context, call *DaemonCall) (any, error) {
		review, shown, err := self.shown(ctx, call)
		if err != nil {
			return nil, err
		}
		if review.personal == nil {
			return nil, ErrMemberReviewChanged
		}
		if err := act(review.personal, ctx, shown, SidecarActConfirmed); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	}
}

// Sets the mode the review showed, where nothing it was read from moved.
func (self *memberReviewDaemon) setAutoApprovals(ctx context.Context, call *DaemonCall) (any, error) {
	params := &MemberReviewParams{}
	if err := self.confirmed(ctx, call, params); err != nil {
		return nil, err
	}
	review, err := self.held(call, params.Review)
	if err != nil {
		return nil, err
	}
	if review.approval == nil {
		return nil, ErrMemberReviewChanged
	}
	committed, err := call.Sidecar.SetSafetyApprovalSettingsIfCurrent(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed},
		review.approval, func(use func() error) error {
			if !memberReviewSessionOpen(call) {
				return ErrMemberReviewChanged
			}
			if use == nil {
				return nil
			}
			return use()
		})
	if err != nil {
		return nil, err
	}
	return &MemberReviewAutoApprovalsSetReply{Committed: committed}, nil
}

// member.review.devices.list's reply.
type MemberReviewDevicesListReply struct {
	Review Id `json:"review"`
	DaemonDevicesListReply
}

// member.review.devices.preview's reply: the plan, or §5.6's refusal, each a review.
type MemberReviewDevicesPreviewReply struct {
	Review Id `json:"review"`
	DaemonDevicesPreviewReply
}

// The opening of a member's other devices, and the device that acts.
func (self *memberReviewDaemon) openDevices(ctx context.Context, call *DaemonCall) (any, error) {
	params, _, err := self.opening(ctx, call)
	if err != nil {
		return nil, err
	}
	devices, err := captureMemberDeviceScopeFrom(ctx, call.Sidecar.captureDaemonMemberTeamScope, call.NetworkId, params.MemberId, params.SidecarId)
	if err != nil {
		return nil, err
	}
	// a source that cannot be read just now withholds a list and does not end the opening
	review := &memberReview{devices: devices, current: func(ctx context.Context) error {
		if devices.Retired() {
			return ErrMemberReviewChanged
		}
		return nil
	}}
	return &MemberReviewDevicesReply{Review: self.hold(call, review), ActingSidecarId: devices.ActingSidecarId()}, nil
}

// The devices under an opening, held as the offers a preview names.
func (self *memberReviewDaemon) listDevices(ctx context.Context, call *DaemonCall) (any, error) {
	params := &MemberReviewParams{}
	opened, err := self.read(ctx, call, params, &params.Review)
	if err != nil {
		return nil, err
	}
	if opened.devices == nil {
		return nil, ErrMemberReviewChanged
	}
	offers, err := opened.devices.Devices(ctx)
	if err != nil {
		return nil, err
	}
	review := &memberReview{offers: offers, current: func(ctx context.Context) error {
		if !offers.Current() {
			return ErrMemberReviewChanged
		}
		return nil
	}}
	return &MemberReviewDevicesListReply{
		Review:                 self.hold(call, review),
		DaemonDevicesListReply: DaemonDevicesListReply{Devices: daemonDevicesOf(offers.Devices())},
	}, nil
}

// What removing one offered device would do, or the core's refusal.
func (self *memberReviewDaemon) previewDevice(ctx context.Context, call *DaemonCall) (any, error) {
	params := &MemberReviewDevicesPreviewParams{}
	opened, err := self.read(ctx, call, params, &params.Review)
	if err != nil {
		return nil, err
	}
	if opened.offers == nil {
		return nil, ErrMemberReviewChanged
	}
	lostAt := time.Time{}
	if params.LostAtMs != 0 {
		lostAt = time.UnixMilli(params.LostAtMs)
	}
	preview, err := opened.offers.PreviewRevoke(ctx, params.SidecarId, params.Reason, lostAt, params.SinceN)
	if err != nil {
		return nil, err
	}
	reply := &MemberReviewDevicesPreviewReply{}
	plan, err := preview.Plan()
	reply.Refusal = daemonDeviceRefusal(err)
	switch {
	case err == nil:
		reply.Plan = NewDaemonDeviceRevokePlan(plan)
	case reply.Refusal == nil:
		return nil, err
	}
	reply.Review = self.hold(call, &memberReview{current: func(ctx context.Context) error {
		if !preview.Current() {
			return ErrMemberReviewChanged
		}
		return nil
	}})
	return reply, nil
}

// The review a read names in params at reviewId, for the person's own app.
func (self *memberReviewDaemon) read(ctx context.Context, call *DaemonCall, params any, reviewId *Id) (*memberReview, error) {
	if err := self.admit(ctx, call); err != nil {
		return nil, err
	}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	return self.held(call, *reviewId)
}

// Whether a review still stands. Refuses one that ended.
func (self *memberReviewDaemon) checkCurrent(ctx context.Context, call *DaemonCall) (any, error) {
	params := &MemberReviewParams{}
	review, err := self.read(ctx, call, params, &params.Review)
	if err != nil {
		return nil, err
	}
	if err := review.current(ctx); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}
