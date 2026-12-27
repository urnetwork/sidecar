//go:build !ios_extension && !sidecar_http

// The device's mail setup offer and the notice read by each member (§11.10).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device-verified placement and quote. The balance service supplies
// the chosen month's reserve using the verified offer. The person's cloud
// bills the owner directly and has no compute balance reserve.
type EnclaveIndexerQuote struct {
	Tier     string
	Provider string
	Label    string
	Shape    string
	// The verified number of mailboxes the network wants indexed.
	MailboxCount int
	// A monthly estimate and the exact amount held for 30 days can differ.
	MonthlyNanoUsd uint64
	HourNanoUsd    int64
	// The indexer reserves by default. A declined reserve must be zero.
	ReserveOptOut    bool
	ReserveNanoUsd   uint64
	ReserveFunded    bool
	PersistentVolume bool
	PinnedHost       bool
	OwnAccount       bool
	Disclosure       string
}

// One review displayed by the client before requesting kind 19. A new
// quote, signer or choice of machine requires another review.
type EnclaveIndexerOffer struct {
	NetworkId Id
	DeviceId  Id
	EnclaveId Id
	Quote     EnclaveIndexerQuote
	Store     bool
	// More mailboxes than the default room holds require the larger
	// brokered shape. Its additional cost draws on the allowance.
	StepUp       bool
	CreditFirst  bool
	MailAccess   string
	Interruption string
}

// The local offer path and the owner's create and designation calls.
// Create must obtain kind 19 approval for the reviewed indexer, provision
// that enclave and admit it. It returns only that incarnation's sidecar id.
// Designate is Sidecar.DesignateIndexerSidecar on the approving device.
type EnclaveIndexer struct {
	DeviceId  Id
	Clock     Clock
	State     func() (*ConfigState, error)
	Services  MailIndexerServices
	Quote     func(context.Context) (EnclaveIndexerQuote, error)
	Create    func(context.Context, EnclaveIndexerOffer, protocol.EnclaveRole) (Id, error)
	Designate func(context.Context, *IndexerDesignation, SidecarActOrigin, SidecarPresenceCheck) error
}

// No safe offer is available here. Mail setup can offer an always-on device.
var ErrEnclaveIndexerUnavailable = errors.New("the network cannot set up a mail indexer enclave here")

// What a device must tell its user about incoming and stored mail.
func enclaveIndexerMailAccess(provider string) string {
	line := "The indexer reads every member's new mail as it arrives. It indexes stored mail only for members who grant access."
	if provider == EnclaveProviderCathedral {
		line += " " + enclaveIndexerCathedralMailWarning
	}
	return line
}

// Setup and replacement are reserved to an Owner's or Admin's current
// signing device. Authority to publish a config head alone is insufficient.
func enclaveIndexerAdministrator(state *ConfigState, deviceId Id, now int64) (*bridge.SidecarRow, bridge.MemberRole, bool) {
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) || !state.IsConfigWriter(deviceId) || state.Suspended(deviceId) {
		return nil, bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, false
	}
	row, standing := state.standingSidecar(deviceId, now)
	memberId, member := configRowMember(row)
	if !standing || !member || configRowEnclave(row) {
		return nil, bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, false
	}
	role := state.Member(memberId).GetRole()
	acl, err := state.Acl()
	return row, role, configRoleAdmitsMembers(role) && err == nil && acl != nil && acl.ConfigSigner(deviceId, memberId)
}

// A local preview. Nothing provisions an enclave or files a designation here.
func (self *EnclaveIndexer) Offer(ctx context.Context) (*EnclaveIndexerOffer, error) {
	return self.offer(ctx, NewEnclaveId())
}

// A preview against the current policy, services and provider quote.
func (self *EnclaveIndexer) offer(ctx context.Context, enclaveId Id) (*EnclaveIndexerOffer, error) {
	if self == nil || self.Clock == nil || self.State == nil || self.Quote == nil || enclaveId == (Id{}) {
		return nil, ErrEnclaveIndexerUnavailable
	}
	quote, err := self.Quote(ctx)
	if err != nil {
		return nil, err
	}
	state, err := self.State()
	if err != nil {
		return nil, err
	}
	row, role, allowed := enclaveIndexerAdministrator(state, self.DeviceId, self.Clock.Now().UnixMilli())
	if !allowed {
		return nil, ErrEnclaveIndexerUnavailable
	}
	mode, known := mailTeamMailMode(state)
	if !known || mode == protocol.TeamMailMode_TEAM_MAIL_MODE_MEMBER_SCOPES {
		return nil, ErrEnclaveIndexerUnavailable
	}
	if _, exists := state.EnclaveIndexer(self.Clock.Now().UnixMilli(), 0, nil); exists {
		return nil, ErrEnclaveIndexerUnavailable
	}
	receivers, known := MailDesignatedReceivers(state, self.Services)
	if !known || len(mailNetworkIndexers(state, receivers)) != 0 {
		return nil, ErrEnclaveIndexerUnavailable
	}
	if quote.Disclosure == "" || quote.MonthlyNanoUsd == 0 || quote.MailboxCount < 0 {
		return nil, ErrEnclaveIndexerUnavailable
	}
	offer := &EnclaveIndexerOffer{
		NetworkId: state.NetworkId(), DeviceId: self.DeviceId, EnclaveId: enclaveId, Quote: quote,
		MailAccess:   enclaveIndexerMailAccess(quote.Provider),
		Interruption: "Mail may be delayed during an unplanned restart or a provider outage.",
	}
	switch quote.Tier {
	case storageTierCommunity:
		if !quote.PersistentVolume || role != bridge.MemberRole_MEMBER_ROLE_OWNER || configRowStorePaired(row) {
			return nil, ErrEnclaveIndexerUnavailable
		}
		offer.Store = true
	case enclaveTierTeam, enclaveTierPro:
	default:
		return nil, ErrEnclaveIndexerUnavailable
	}
	switch {
	case quote.Provider == EnclaveProviderCathedral && quote.Label == "" && quote.PinnedHost && !quote.OwnAccount &&
		quote.HourNanoUsd > 0:
		room := EnclaveIndexerShapeFor(nil, quote.MailboxCount)
		if room.ShapeId != quote.Shape {
			return nil, ErrEnclaveIndexerUnavailable
		}
		offer.StepUp = room.StepUp
		if quote.ReserveOptOut {
			if quote.ReserveNanoUsd != 0 {
				return nil, ErrEnclaveIndexerUnavailable
			}
			offer.Interruption += " Without a reserve, the indexer can stop when the balance runs out."
		} else {
			amount, err := DefaultComputeEnclaveMonthSettings().Quote(quote.HourNanoUsd)
			if err != nil || quote.ReserveNanoUsd != uint64(amount) {
				return nil, ErrEnclaveIndexerUnavailable
			}
			offer.CreditFirst = !quote.ReserveFunded
			offer.Interruption += " The indexer can also stop when both the balance and its reserve run out."
		}
	case EnclaveCloudKnown(quote.Provider) && quote.OwnAccount && quote.ReserveNanoUsd == 0 &&
		quote.Shape == "cpu-2" && quote.Label != "":
	default:
		return nil, ErrEnclaveIndexerUnavailable
	}
	return offer, nil
}

// Only the confirmed owner or admin's device may choose the role. Recheck
// the entire offer before approval, then verify the signed admission before
// filing the designation. The stable id permits a retry of the same create.
func (self *EnclaveIndexer) Setup(ctx context.Context, reviewed EnclaveIndexerOffer, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed || self == nil || self.Create == nil || self.Designate == nil {
		return ErrEnclaveIndexerUnavailable
	}
	current, err := self.offer(ctx, reviewed.EnclaveId)
	if err != nil {
		return err
	}
	if *current != reviewed || current.CreditFirst {
		return ErrEnclaveIndexerUnavailable
	}
	sidecarId, err := self.Create(ctx, reviewed, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	if err != nil {
		return err
	}
	state, err := self.State()
	if err != nil {
		return err
	}
	now := self.Clock.Now().UnixMilli()
	_, role, allowed := enclaveIndexerAdministrator(state, self.DeviceId, now)
	if !allowed || state.NetworkId() != reviewed.NetworkId || state.Suspended(sidecarId) ||
		reviewed.Store && role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		return ErrEnclaveSettingsConflict
	}
	row, standing := state.standingSidecar(sidecarId, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(reviewed.EnclaveId) ||
		(reviewed.Store && row.GetCapabilities()&configCapabilityPersistentDisk == 0) {
		return ErrEnclaveSettingsConflict
	}
	if _, exists := state.EnclaveIndexer(now, 0, nil); exists {
		return ErrEnclaveSettingsConflict
	}
	return self.Designate(ctx, &IndexerDesignation{
		EnclaveId: &reviewed.EnclaveId, Store: reviewed.Store, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Services: []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MAIL, protocol.IndexerService_INDEXER_SERVICE_SEARCH},
	}, origin, check)
}

// A member sees the notice from designation time, including the 24 hours
// before an indexer may first receive. The signing device identifies who
// set it up. ReadAt is when reception may begin, never evidence that it did.
type EnclaveIndexerNotice struct {
	EnclaveId Id `json:"enclave_id"`
	SignerId  Id `json:"signer_id"`
	// The member whose device that is, the zero Id for one the log no longer holds (Sidecar.EnclaveIndexerNotice).
	SignerMemberId Id `json:"signer_member_id"`
	// That member's address and that device's name as this device has them, "" for none, and whether it's this member.
	SignerName   string    `json:"signer_name"`
	SignerDevice string    `json:"signer_device"`
	Mine         bool      `json:"mine"`
	Designated   time.Time `json:"designated"`
	ReadAt       time.Time `json:"read_at"`
	Provider     string    `json:"provider"`
	Disclosure   string    `json:"disclosure"`
	MailAccess   string    `json:"mail_access"`
	// The incarnation that receives, or will once ReadAt has passed; the zero Id while none is let in.
	SidecarId Id `json:"sidecar_id"`
	// It receives now: the log lets it listen for the network's mail, its time has come, and a short time ago it told this
	// device that the mail edge gives it streams. False while any of that isn't known.
	Receiving bool `json:"receiving"`
	// The device that started that incarnation and let it in, and its member: another than the signer's after a restart, by
	// the keeper too.
	StarterId       Id `json:"starter_id"`
	StarterMemberId Id `json:"starter_member_id"`
	// Owners and Admins are told of each start after the first, and which device it was: Administrator is whether this
	// member is one, and only for them is Restarted ever true.
	Administrator bool   `json:"administrator"`
	Restarted     bool   `json:"restarted"`
	StarterDevice string `json:"starter_device"`
	// Whether this member lets it read and search their saved mail: EnclaveSavedMail*, "" while that can't be read.
	SavedMail string `json:"saved_mail"`
	// When it last answered this device as the computer that was let in; zero while it hasn't. That says nothing of what
	// runs in it, and no text calls it checked or genuine (owner decision 1499).
	Answered time.Time `json:"answered"`
}

// EnclaveIndexerNotice.SavedMail.
const (
	EnclaveSavedMailShared    = "shared"
	EnclaveSavedMailNotShared = "not_shared"
)

// Names what a person was told: another key is told anew. A member is told of each enclave once, an Owner or Admin of each
// new start too.
func (self *EnclaveIndexerNotice) Key() string {
	if self.Restarted {
		return self.EnclaveId.String() + "/" + self.SidecarId.String()
	}
	return self.EnclaveId.String()
}

// The provider and its disclosure must be resolved by the reader for this
// exact enclave id. Where they cannot be read now they are left empty: the
// member is told at once all the same, and of who runs it at a later read.
// Retiring the signed designation removes its notice.
func (self *ConfigState) IndexerNotice(now time.Time, settings *EnclaveSettings, services MailIndexerServices,
	disclosure func(enclaveId Id) (provider string, line string, err error)) (*EnclaveIndexerNotice, error) {
	if self == nil || settings == nil || settings.IndexerTeamReceptionDelay <= 0 || services == nil || disclosure == nil {
		return nil, ErrEnclaveIndexerUnavailable
	}
	mode, known := mailTeamMailMode(self)
	if !known || mode == protocol.TeamMailMode_TEAM_MAIL_MODE_MEMBER_SCOPES {
		return nil, nil
	}
	indexer, ok := self.EnclaveIndexer(now.UnixMilli(), settings.IndexerTeamReceptionDelay, nil)
	if !ok {
		return nil, nil
	}
	offered, opened := services(indexer.Indexer())
	if !opened {
		return nil, errMailIndexerServicesSealed
	}
	if !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_MAIL) {
		return nil, nil
	}
	provider, line, err := disclosure(indexer.EnclaveId)
	if err != nil || provider == "" || line == "" {
		provider, line = "", ""
	}
	return &EnclaveIndexerNotice{
		EnclaveId: indexer.EnclaveId, SignerId: indexer.Signer,
		Designated: time.UnixMilli(indexer.TimeMs), ReadAt: time.UnixMilli(indexer.ReceptionMs),
		Provider: provider, Disclosure: line, MailAccess: enclaveIndexerMailAccess(provider),
	}, nil
}
