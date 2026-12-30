// Re-forming a repo's group (KEYS-M2-25; D-KEYS-12, D-KEYS-13, FI-5, FI-12; §10.8's site loss, plan-KEYS-reform-ladder's
// rules as QD-074 decided them, DESIGN-DETAILS 6.2.4's Re-form): what a device does after a site loss took gkm's
// objects, and for a group that a refused generation stalled, and what every other member does when it meets the new
// group.
//
//	re-former  a device §10.6's GroupForm rule allows, a repo admin's and in an owner-bound repo only the owner's
//	           consented device, that holds the whole ladder in its keychain, RK_g with each Signed GenRotate:
//	           1  draws a new 16-byte group id and signs a GroupForm naming the group it re-forms and the newest
//	              generation g it holds; keeps the whole request in the keychain before it posts it
//	           2  POST /gkm/repos/<id>/forms: gkm writes the owner marker and the form;
//	              a marker another repo holds means the id is taken and another is drawn, and a form
//	              that lost its place to another re-form is dropped, since the group that stands is adopted instead;
//	              one refused 409 with a generation of the group it re-forms past g, which gkm's fence answers when
//	              a claim landed first (QD-1187), is dropped too, and the re-former takes that generation and drafts
//	              again at it, at most ReformRedraftCount times, then waits (ErrGkmWait); one refused 403 whose pin
//	              is not this state's, as gkm refuses one before its previous base, is dropped and drafted again at
//	              this state once, where the signer rule is held anew
//	           3  POST ladder: gen/1 to gen/<g>, the old Signed GenRotates byte for byte, ascending,
//	              LadderBatchCount (64) a call
//	           4  moves its own pins to the new group, its generation pin (g, C_g) unchanged
//	           5  unless asked with Reseed, which takes the form and the ladder and nothing else, all gkm takes while
//	              repo/ reads keying or deleted, as §19.10's groups step asks first for every repo it places, a live
//	              repo's second call coming once activate has taken repo/ to active (owner decision 618) and a
//	              deleted one's step 5 at this device's syncs once it is restored (QD-1143): rotates to g+1, the
//	              first generation that names the new group, which stages every delivery as any rotation does,
//	              ReaderWraps, DelegationWraps and each reading member's RecoveryWrap, so a member whose devices are
//	              lost keeps its recovery code's access. A rotation that landed is not made again
//	           A kill at any step resumes from the keychain's record with the same bytes: every write at gkm is an
//	           If-None-Match create that equal bytes resume.
//	resume     a record left at step 5 is finished by the re-former's own syncs (QD-1143), however and on whichever
//	           device its repo comes back: a sync whose verified state shows the repo standing, no RepoDelete or the
//	           newest one restored, tries step 5, at most once a ReformResumeInterval while gkm refuses the rotation's
//	           writes, which it takes for an active repo/ alone (§10.6's checks row), the time of each try kept in the
//	           record before the try; the rotation draws afresh over a draft a refused try left once it is older than
//	           RotateDraftMaxAge, since gkm's claim check refuses a time past its skew (QD-1147). A sync never drafts a
//	           re-form, and leaves a record cut short before step 5 to ReformGroup, as the groups step run again asks
//	           it. The step's second call asks with Resume, and a call with Reseed or Resume that finds no record
//	           answers the group this device pins where the repo's newest form at gkm names it, so neither the step's
//	           second call after a sync finished its re-form nor the step run again drafts a second re-form
//	member     at each sync a device whose pinned group
//	           is not the one the repo's newest GroupForm names follows the forms from its own group to the newest:
//	           each a Signed GroupForm of the repo, verified under its signer's admitted key, its signer held to
//	           §10.6's rule at the auth pin the form carries (QD-643): at that state where this device's retained log
//	           reaches it, waiting for one above its tip, judging nothing of one before its previous base, which
//	           counts against no one, and refusing one off its chain as a fork; the new group's ladder must have
//	           reached the form's generation,
//	           chain from gen/1 by parent_commitment, and hold, byte for byte, every statement this device has
//	           cached, its own generation pin (g, C_g) among them. A mismatch, or a form whose generation is below
//	           this device's own pin, is alarmed and nothing is adopted: the pin never falls (I-16). Then its pins
//	           move to the new group, and it returns by a late wrap or by its member's recovery code
//	statements gen/<k> of a re-formed group at or below its form's generation names the group it was claimed in,
//	           so a statement naming another group is taken there only under a form this device verified, and is
//	           still held to its signer's key, its repo and the C_k chain (parseServedGeneration)
//	deliveries a delivery read from, or written in, the group this device pinned names that group, a generation the
//	           ladder carried included (rule 7; GkmDeliveryCheckArgs.GroupId), as gkm's wrap checks hold it to the
//	           path's group: a holder answers a late ask of the form's generation there before the re-former rotates
//	depositor  reads no GroupForm (QD-156 gives the forms route r, rw and admin), and gkm's drop-key route serves
//	           the newest group's generations: its pinned statement among the ladder's, byte for byte as the old
//	           group held it, and the re-former's rotation chained from it, so its generation pin, which compares
//	           (g, C_g) (rule 8), follows that chain to the new group (movePinsAlongChain)
//	heads      a GenHead of the group this device's adopted re-form replaced compares (g, C_g) along the form, whose
//	           ladder carries every C_k (DESIGN-DETAILS 6.2.6); a group this device never met is compared by nothing
//
// Readings, where the rule is not explicit. Rule 9 says later rotations run as usual, and a rotation is the one path
// that stages RecoveryWraps, which only the member's own device may write otherwise, so "re-adds readers, ReaderWraps
// and RecoveryWraps" is the re-former's rotation. §10.6's "a network admin's"
// is a member whose role is Owner or Admin, the roles the rest of this package treats as the network's admins. A
// depositor's pin takes a new group id at a generation past its pin, along a chain it verified, where rule 8 speaks
// of an equal (g, C_g), which a depositor, holding no group, never meets.
//
// evs resolves a statement's gen/<g> through the repo's GroupForms by GkmVerifyGroupForm (evsservice's
// generation_resolve.go). Not built here, each failing closed: a member two re-forms behind, whose middle form a
// second site loss took, refuses the chain and alarms, and returns by its recovery code.
//
// Calls testHookSecret through the ladder's own functions at every key sealed.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A re-formed group failed a member's checks: its form's signer, its ladder against this device's cached C_k, or
// its generation against this device's pin. Nothing of it is adopted.
var ErrGkmReformRefused = errors.New("gkm: a re-formed group failed its member checks")

// The phases a re-form's record holds.
const (
	// the request is drafted; the form may or may not stand at gkm
	gkmReformPhasePosting = 1
	// the form stands; the ladder is going up
	gkmReformPhaseLadder = 2
	// the ladder stands and this device's pins name the new group; the rotation remains
	gkmReformPhaseFinishing = 3
)

// The barriers around a re-form's writes at gkm, keyed by the new group: the forms POST, whose owner marker and form
// are each an If-None-Match create there, and each ladder call.
const (
	gkmBarrierReformFormBefore   = "gkm.reform.form.before"
	gkmBarrierReformFormAfter    = "gkm.reform.form.after"
	gkmBarrierReformLadderBefore = "gkm.reform.ladder.before"
	gkmBarrierReformLadderAfter  = "gkm.reform.ladder.after"
)

// What a re-form calls at gkm beside the group flows: GkmApi's methods, so a test fakes them.
type GkmReformApi interface {
	Reform(ctx context.Context, repoId Id, request *protocol.GkmGroupReformRequest) error
	UploadLadder(ctx context.Context, repoId Id, groupId Id, request *protocol.GkmLadderRequest) error
}

var _ GkmReformApi = (*GkmApi)(nil)

// Reads the store's latest GroupForm independently of its ordinary forms cache.
type gkmMigrationFormReader interface {
	LatestMigrationForm(ctx context.Context, repoId Id) (*bridge.Signed, error)
}

// More of §8.6's admin right than a repo's rows show, a rule's admin action among them, for a state that can
// compute it. A device it names may sign a GroupForm of a repo that is not owner-bound.
type GkmRepoAdminView interface {
	RepoAdmins(repoId Id) []Id
}

// §10.6's GroupForm signer rule at a state: a standing writable sidecar without capability bit 3 and, in an
// owner-bound repo, the owner's consented device; outside owner-bound kinds, one of the repo's admins, its access log's
// RepoAdmins (owner decision 8) but for the network's admin inbox, a device of a network admin, a member whose role is Owner or Admin, or a device a
// state answering GkmRepoAdminView names. ErrGkmNotWriter for a signer the rule refuses. The rows hold no deletion's
// effect on these, so a repo re-seeded as deleted is re-formed by the devices that formed it.
func GkmFormSignerAllowed(view GkmAuthView, repoId Id, signerId Id) error {
	if view == nil {
		return fmt.Errorf("%w: no verified state", ErrGkmUnavailable)
	}
	repo := view.Repo(repoId)
	if repo == nil {
		return fmt.Errorf("%w: repo %s", ErrGkmNoRepo, repoId)
	}
	row := view.SidecarRow(signerId)
	if !gkmRowStanding(row) || gkmRowReadOnly(row) {
		return fmt.Errorf("%w: a GroupForm needs a standing, writable sidecar", ErrGkmNotWriter)
	}
	if configRowEnclave(row) {
		return fmt.Errorf("%w: an agents' enclave cannot sign a GroupForm", ErrGkmNotWriter)
	}
	if repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		if len(repo.GetOwnerMemberId()) == 0 && listenersRepoConfigWriter(view, repoId, signerId, time.Time{}) {
			return nil
		}
		return fmt.Errorf("%w: a listeners GroupForm needs a config writer and an ownerless repo", ErrGkmNotWriter)
	}
	if ownerMemberId := repo.GetOwnerMemberId(); 0 < len(ownerMemberId) {
		consented := slices.ContainsFunc(repo.GetConsentedSidecarIds(), func(consentedId []byte) bool {
			return bytes.Equal(consentedId, signerId.Bytes())
		})
		if !bytes.Equal(ownerMemberId, row.GetMemberId()) || !consented {
			return fmt.Errorf("%w: an owner-bound repo's GroupForm is its owner's consented device's", ErrGkmNotWriter)
		}
		return nil
	}
	// the network's admin inbox is its Owners' and Admins' alone, whose devices the next rule names: an admin row that
	// outlived its member's role forms nothing (§15.8), and neither does one that a device filed for itself in the Team's
	// record or directory (§8.8), whose right the last rule judges
	if repo.GetInbox() != protocol.RepoInbox_REPO_INBOX_ADMIN && !aclTeamOwnRow(repo, signerId) {
		for _, admin := range repo.GetAdmins() {
			if AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), signerId.Bytes()) {
				return nil
			}
		}
	}
	if memberId, err := IdFromBytes(row.GetMemberId()); err == nil {
		if member := view.Member(memberId); member != nil {
			switch member.GetRole() {
			case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN:
				return nil
			}
		}
	}
	if adminView, ok := view.(GkmRepoAdminView); ok && slices.Contains(adminView.RepoAdmins(repoId), signerId) {
		return nil
	}
	if config, ok := view.(interface {
		Acl() (*AclState, error)
		TimeMs() int64
	}); ok {
		acl, err := config.Acl()
		if err != nil {
			return err
		}
		access := acl.EvsAccess(AclSidecarSubject(signerId), repoId, AclTokenAudienceGkm, time.UnixMilli(config.TimeMs()))
		if access.Rights.Has(AclEvsAdmin) {
			return nil
		}
	}
	return fmt.Errorf("%w: a GroupForm is a repo admin's or a network admin's device's", ErrGkmNotWriter)
}

// A GroupForm this device verified.
type gkmVerifiedForm struct {
	// the Signed GroupForm, encoded
	signedBytes     []byte
	signerId        Id
	groupId         Id
	previousGroupId Id
	generation      uint64
	// the signer's state when it signed (QD-643), at which its right to form the group is judged
	auth *bridge.AuthPin
	// Present for a cross-log merge.
	moved *GkmMovedLadder
	// of a moved form nobody vouches for (ErrGkmMovedFormUnvouched): its pin is retained, and the signer might form the
	// group there
	allowedAtPin bool
}

// A Signed GroupForm of the repo, verified under its signer's admitted key and held to its shape. Who may sign one
// is GkmFormSignerAllowed's.
func gkmParseGroupForm(state GkmAuthView, repoId Id, signed *bridge.Signed) (*gkmVerifiedForm, error) {
	if signed == nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_GROUP_FORM) {
		return nil, fmt.Errorf("%w: no Signed GroupForm", ErrGkmMalformed)
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil, fmt.Errorf("%w: a GroupForm names no signer", ErrGkmMalformed)
	}
	body := &protocol.GroupForm{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, fmt.Errorf("%w: a GroupForm: %w", ErrGkmMalformed, err)
	}
	groupId, err := IdFromBytes(body.GetGroupId())
	if err != nil || groupId == (Id{}) || !bytes.Equal(body.GetRepoId(), repoId.Bytes()) || body.GetGeneration() == 0 {
		return nil, fmt.Errorf("%w: a GroupForm of another repo, or of no group or generation", ErrGkmMalformed)
	}
	moved, err := ParseGkmMovedLadder(body)
	if err != nil {
		return nil, err
	}
	form := &gkmVerifiedForm{signerId: signerId, groupId: groupId, generation: body.GetGeneration(), auth: body.GetAuth(), moved: moved}
	if previous := body.GetPreviousGroupId(); 0 < len(previous) {
		form.previousGroupId, err = IdFromBytes(previous)
		if err != nil || form.previousGroupId == (Id{}) || form.previousGroupId == groupId {
			return nil, fmt.Errorf("%w: a GroupForm's previous group", ErrGkmMalformed)
		}
	}
	unvouched := false
	if moved != nil {
		at, err := gkmMovedFormAuth(state, form.auth)
		if errors.Is(err, ErrGkmAuthNotRetained) {
			// signed before what this device retains, as every one is to a device that joined at a later base
			at = nil
		} else if err != nil {
			return nil, err
		}
		if err := gkmMovedFormAllowed(state, at, repoId, signerId, signed, moved); err != nil {
			if _, given := hostedMergeEntryIn(state, moved.SourceGenesis); given {
				return nil, err
			}
			form.allowedAtPin = at != nil && GkmFormSignerAllowed(at, repoId, signerId) == nil
			if at != nil && !form.allowedAtPin {
				return nil, err
			}
			// no entry names the store: a later generation may vouch for it (§11.13.1's vouch row, gkm_moved_vouch.go),
			// as one has to once a base passes the pin, so what a device answers doesn't turn on what it retains
			unvouched = true
		}
		if at != nil {
			state = at
		}
	}
	publicKey, err := GkmIdentityKeys(state)(signerId)
	if err != nil {
		return nil, err
	}
	if err := bridge.VerifySigned(signed, gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, bridge.SignedKeyAlgSigning, publicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGkmAuthentication, err)
	}
	form.signedBytes, err = gkmSignedBytes(signed)
	if err != nil {
		return nil, err
	}
	if unvouched {
		return form, ErrGkmMovedFormUnvouched
	}
	return form, nil
}

// Whether the form that carries a moved repo's keys counts. at is its pin's state, nil where newest doesn't retain it. Its
// signer must be allowed at the pin where that is retained. One that is allowed still could sign the same today. For any
// other, which could sign under a date before its removal, and past retention, the entry of the store that the keys come
// from judges by the form's exact bytes (evs_moved_refs.go; decision 1439): the keys outlive the device that brought them,
// and it can sign no other form. Without an entry only a signer that is allowed still counts.
func gkmMovedFormAllowed(newest GkmAuthView, at GkmAuthView, repoId Id, signerId Id, signed *bridge.Signed, moved *GkmMovedLadder) error {
	entry, given := hostedMergeEntryIn(newest, moved.SourceGenesis)
	if at != nil {
		if err := GkmFormSignerAllowed(at, repoId, signerId); err != nil {
			return err
		}
	}
	if at != nil || !given {
		if err := GkmFormSignerAllowed(newest, repoId, signerId); err == nil || !given {
			return err
		}
	}
	brought, err := hostedMergeBrought(newest, entry, repoId, signerId, moved.MigrationId)
	if err != nil {
		return fmt.Errorf("%w: a GroupForm of moved keys: %w", ErrGkmNotWriter, err)
	}
	signedBytes, err := gkmSignedBytes(signed)
	if err != nil {
		return err
	}
	if sha256.Sum256(signedBytes) != brought.GroupFormSha256 {
		return fmt.Errorf("%w: a GroupForm of moved keys: %w: another form", ErrGkmNotWriter, errMergeEntryVouchesNot)
	}
	return nil
}

// What a server reads of a GroupForm to resolve a statement's gen/<g> through a repo's forms (plan-KEYS-reform-ladder
// rule 8): the group the form makes, the group it re-forms, zero for a creation's, and the newest generation its
// ladder carries.
type GkmGroupFormFacts struct {
	GroupId         Id
	PreviousGroupId Id
	Generation      uint64
	Moved           *GkmMovedLadder
}

// A Signed GroupForm of repoId, its stored bytes verified under its signer's admitted key in state and held to their
// shape, as a member verifies one before it judges the signer (gkmParseGroupForm), for a server that resolves a
// statement's gen/<g> through the repo's forms (rule 8). Who may sign one is GkmFormSignerAllowed's, which a server
// does not judge: it may retain no state at the form's pin, and every member judges it before it adopts the group.
func GkmVerifyGroupForm(state GkmAuthView, repoId Id, signedBytes []byte) (*GkmGroupFormFacts, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: a stored GroupForm: %w", ErrGkmMalformed, err)
	}
	form, err := gkmParseGroupForm(state, repoId, signed)
	if err != nil && !errors.Is(err, ErrGkmMovedFormUnvouched) {
		return nil, err
	}
	return &GkmGroupFormFacts{GroupId: form.groupId, PreviousGroupId: form.previousGroupId, Generation: form.generation, Moved: form.moved}, nil
}

// §10.6's GroupForm signer rule judged at the auth pin the form carries (QD-643; R1's judged row): at the state of
// that pin where this device's retained log reaches it; ErrGkmAuthAhead, to wait on, for a pin above its tip; a
// verdict that judges nothing for one before its previous base, which counts against no one; and a refusal with
// Fork for one off its chain, as for any judged pin. A form with no pin is refused, and so is a signer the rule does
// not allow at the pin, or whose pin's state does not hold the repo.
func gkmJudgeFormSigner(state GkmAuthView, repoId Id, form *gkmVerifiedForm) (GkmVerdict, error) {
	at, verdict, err := gkmJudgedView(state, form.auth)
	if err != nil || verdict.Refused || verdict.NotJudged {
		return verdict, err
	}
	err = GkmFormSignerAllowed(at, repoId, form.signerId)
	switch {
	case err == nil:
		return GkmVerdict{}, nil
	case errors.Is(err, ErrGkmNotWriter), errors.Is(err, ErrGkmNoRepo):
		return gkmRefuse(GkmRefusalSigner, "a GroupForm by a device that may not form the group at its pin %d", form.auth.GetVersion()), nil
	}
	return GkmVerdict{}, err
}

// The error a refused form's verdict answers, its alarm raised: head_alarm for a pin off this device's chain, refused
// for any other.
func (self *GkmGroupClient) refuseForm(repoId Id, form *gkmVerifiedForm, verdict GkmVerdict) error {
	kind := GkmAlarmRefused
	if verdict.Fork {
		kind = GkmAlarmHead
	}
	self.alarm(&GkmAlarm{
		Kind: kind, RepoId: repoId, GroupId: form.groupId, Generation: form.generation, SidecarId: form.signerId,
		Reason: verdict.Reason, Detail: verdict.Detail,
	})
	return fmt.Errorf("%w: %s", ErrGkmReformRefused, verdict.Detail)
}

// The keychain name of the GroupForm this device adopted for a repo's pinned group, kept only for a re-formed one.
func gkmFormRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "form")
}

// The re-form's GroupForm this device verified and adopted for the repo's pinned group, nil for a group a creation
// formed. It was verified before it was stored, so it is held to its format alone here.
func (self *GkmGroupClient) adoptedForm(repoId Id) (*gkmVerifiedForm, error) {
	encoded, err := self.getRecord(gkmFormRecordName(repoId))
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	signed := &bridge.Signed{}
	body := &protocol.GroupForm{}
	if err := proto.Unmarshal(encoded, signed); err != nil {
		return nil, fmt.Errorf("%w: a stored GroupForm", ErrGkmMalformed)
	}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, fmt.Errorf("%w: a stored GroupForm", ErrGkmMalformed)
	}
	groupId, err := IdFromBytes(body.GetGroupId())
	if err != nil {
		return nil, fmt.Errorf("%w: a stored GroupForm", ErrGkmMalformed)
	}
	previousGroupId, err := IdFromBytes(body.GetPreviousGroupId())
	if err != nil {
		return nil, fmt.Errorf("%w: a stored GroupForm", ErrGkmMalformed)
	}
	// its pin too: the floor a moved repo's ladder generations answer to in this store's log (§10.5's merge row;
	// gkmGroupManager.movedFloor)
	moved, err := ParseGkmMovedLadder(body)
	if err != nil {
		return nil, err
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil && moved != nil {
		return nil, fmt.Errorf("%w: a stored moved GroupForm's signer", ErrGkmMalformed)
	}
	return &gkmVerifiedForm{
		signedBytes: encoded, signerId: signerId, groupId: groupId, previousGroupId: previousGroupId,
		generation: body.GetGeneration(), auth: body.GetAuth(), moved: moved,
	}, nil
}

// The moved form this device follows the repo by, where its records of the repo are of state's log already. Nil for none.
func (self *GkmGroupClient) followedMove(state GkmAuthView, repoId Id) (*gkmVerifiedForm, error) {
	kept, err := self.adoptedForm(repoId)
	if err != nil || kept == nil || kept.moved == nil {
		return nil, err
	}
	named, err := self.recordsLog(repoId)
	if err != nil || named == nil || !bytes.Equal(named, gkmStateLog(state)) {
		return nil, err
	}
	return kept, nil
}

// Whether form is the same device's next one of the move that self made, as it signs one where the source's key turned
// meanwhile (§10.5's merge row). It takes no records out of another log, which self did, so this log alone judges it, as it
// judges any re-form.
func (self *gkmVerifiedForm) goesOnIn(form *gkmVerifiedForm) bool {
	return self != nil && form.moved != nil && self.signerId == form.signerId &&
		self.moved.MigrationId == form.moved.MigrationId && self.moved.SourceGenesis == form.moved.SourceGenesis
}

// The re-form's GroupForm naming groupId, for a device that meets a re-formed group it never adopted, a joiner or a
// first wrap's reader: read from gkm, verified, its signer held to §10.6's rule, and kept. Nil for a group no
// re-form made.
func (self *GkmGroupClient) learnForm(ctx context.Context, state GkmAuthView, repoId Id, groupId Id) (*gkmVerifiedForm, error) {
	signed, err := self.serviceForm(ctx, repoId, groupId)
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, nil
	}
	form, err := self.verifyServedForm(ctx, state, repoId, signed)
	if err != nil || form.previousGroupId == (Id{}) {
		return nil, err
	}
	return form, nil
}

// Finds a group's form in a reply ordered from earliest to latest.
func gkmFormOfGroup(forms []*bridge.Signed, groupId Id) *bridge.Signed {
	for index := len(forms) - 1; 0 <= index; index -= 1 {
		body := &protocol.GroupForm{}
		if err := proto.Unmarshal(forms[index].GetBody(), body); err == nil && bytes.Equal(body.GetGroupId(), groupId.Bytes()) {
			return forms[index]
		}
	}
	return nil
}

// Verifies the selected form and keeps a re-form's evidence before its generations are interpreted.
func (self *GkmGroupClient) verifyServedForm(ctx context.Context, state GkmAuthView, repoId Id, signed *bridge.Signed) (*gkmVerifiedForm, error) {
	form, err := self.parseVouchedForm(ctx, state, repoId, signed)
	if err != nil {
		return nil, err
	}
	if form.previousGroupId == (Id{}) {
		return form, nil
	}
	verdict, err := gkmJudgeFormSigner(state, repoId, form)
	if err != nil {
		return nil, err
	}
	if verdict.Refused {
		return nil, self.refuseForm(repoId, form, verdict)
	}
	if err := self.checkServedCarrier(repoId, form); err != nil {
		return nil, err
	}
	if err := self.args.Secrets.Put(gkmFormRecordName(repoId), form.signedBytes); err != nil {
		return nil, err
	}
	return form, nil
}

// gen/<k> as groupId serves it, verified under its signer's admitted key: the group's own statement, or, in a
// re-formed group at or below its form's generation, the statement the ladder carried, which names the group it was
// claimed in (plan-KEYS-reform-ladder rule 3). The statement of another group is taken only under a form this device
// verified, and still names the repo. What ParseGenRotate refuses is refused, but a signer this state does not know
// under a statement pinned above it is ErrGkmAuthAhead: it is judged once the log reaches the pin (§10.9).
func (self *GkmGroupClient) parseServedGeneration(ctx context.Context, state GkmAuthView, repoId Id, groupId Id, generation uint64, signedBytes []byte) (*GkmGeneration, error) {
	signed := &bridge.Signed{}
	rotate := &protocol.GenRotate{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: gen object: %w", ErrGkmMalformed, err)
	}
	if err := proto.Unmarshal(signed.GetBody(), rotate); err != nil {
		return nil, fmt.Errorf("%w: GenRotate: %w", ErrGkmMalformed, err)
	}
	form, err := self.adoptedForm(repoId)
	if err != nil {
		return nil, err
	}
	if form != nil && form.moved != nil && form.groupId == groupId && generation <= form.generation {
		return self.parseMovedGeneration(ctx, repoId, form, generation, signedBytes, signed)
	}
	if bytes.Equal(rotate.GetGroupId(), groupId.Bytes()) {
		parsed, err := ParseGenRotate(signedBytes, groupId, generation, GkmIdentityKeys(state))
		if pin := rotate.GetAuth().GetVersion(); errors.Is(err, ErrGkmAuthentication) && state.Pin().GetVersion() < pin {
			// its signer may be admitted, or have its key, only at an entry this device has yet to read
			return nil, gkmPinAhead(pin, "gen/%d's signer at pin %d, above the state's %d", generation, pin, state.Pin().GetVersion())
		}
		return parsed, err
	}
	namedGroupId, err := IdFromBytes(rotate.GetGroupId())
	if err != nil {
		return nil, fmt.Errorf("%w: gen/%d names no group", ErrGkmMalformed, generation)
	}
	if form == nil || form.groupId != groupId {
		if form, err = self.learnForm(ctx, state, repoId, groupId); err != nil {
			return nil, err
		}
	}
	if form == nil || form.groupId != groupId || form.generation < generation || !bytes.Equal(rotate.GetRepoId(), repoId.Bytes()) {
		return nil, fmt.Errorf("%w: gen/%d of another group or generation", ErrGkmMalformed, generation)
	}
	if form.moved != nil {
		return self.parseMovedGeneration(ctx, repoId, form, generation, signedBytes, signed)
	}
	return ParseGenRotate(signedBytes, namedGroupId, generation, GkmIdentityKeys(state))
}

// What a re-form reads.
type GkmReformArgs struct {
	RepoId Id
	// The form and the ladder, and nothing else: all gkm takes while repo/ reads keying or deleted
	// (§10.6's checks row), since the generation claim and the Adds' commits are writes it takes only for an active
	// repo/. §19.10's groups step asks it first for every repo it places (owner decisions 82 and 618). The rotation
	// and the Adds follow from the keychain's record: for a live repo by the step's second call once activate has
	// taken repo/ to active, and for a repo re-seeded as deleted by this device's own syncs once it is restored
	// (QD-1143). Where no record stands and the repo's newest form at gkm names the group this device pins, that
	// group is the answer and nothing is drafted, so the step run again re-forms no group a re-form already made.
	Reseed bool
	// Only the re-form the keychain's record holds, as the groups step's second call asks: where no record stands
	// nothing is drafted, and the answer is the group this device pins where the repo's newest form at gkm names it,
	// a sync having finished the re-form first, else ErrGkmKeyMissing.
	Resume bool
	// Set only by a migration with independently authenticated, frozen source keys.
	moved *GkmMovedLadder
	// The group this device pins is the one an earlier form of the same migration made, and is formed again over moved.
	again bool
}

// A re-form under way, as the keychain holds it.
type gkmReformRecord struct {
	phase      int
	groupId    Id
	generation uint64
	// the GkmGroupReformRequest, byte for byte
	request []byte
	// when a sync last tried the finishing phase (QD-1143), zero for never
	resumedAt time.Time
}

// version | phase | group_id | u64 generation | u32 length | request | u64 resumed_at_ms, the last absent from a
// record no sync has tried.
func (self *gkmReformRecord) encode() []byte {
	encoded := []byte{gkmRecordVersion, byte(self.phase)}
	encoded = append(encoded, self.groupId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.generation)
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(self.request)))
	encoded = append(encoded, self.request...)
	if !self.resumedAt.IsZero() {
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(self.resumedAt.UnixMilli()))
	}
	return encoded
}

// A re-form record's fields.
func decodeGkmReformRecord(encoded []byte) (*gkmReformRecord, error) {
	malformed := fmt.Errorf("%w: a re-form record", ErrGkmMalformed)
	headByteCount := 2 + gkmIdByteCount + 8 + 4
	if len(encoded) < headByteCount || encoded[0] != gkmRecordVersion {
		return nil, malformed
	}
	groupId, err := IdFromBytes(encoded[2 : 2+gkmIdByteCount])
	if err != nil {
		return nil, malformed
	}
	record := &gkmReformRecord{
		phase:      int(encoded[1]),
		groupId:    groupId,
		generation: binary.BigEndian.Uint64(encoded[2+gkmIdByteCount:]),
	}
	requestByteCount := binary.BigEndian.Uint32(encoded[headByteCount-4:])
	tail := encoded[headByteCount:]
	if uint64(len(tail)) < uint64(requestByteCount) {
		return nil, malformed
	}
	record.request = bytes.Clone(tail[:requestByteCount])
	switch tail = tail[requestByteCount:]; len(tail) {
	case 0:
	case 8:
		record.resumedAt = time.UnixMilli(int64(binary.BigEndian.Uint64(tail)))
	default:
		return nil, malformed
	}
	return record, nil
}

// The re-form's routes, or ErrGkmUnavailable for an api that serves none.
func (self *GkmGroupClient) reformApi() (GkmReformApi, error) {
	api, ok := self.args.Api.(GkmReformApi)
	if !ok {
		return nil, fmt.Errorf("%w: this api serves no re-form route", ErrGkmUnavailable)
	}
	return api, nil
}

// Re-forms the repo's group from this device's keychain. See the file header. It returns the new group's id once
// its steps are done, and resumes a re-form a kill or a wait cut short. ErrGkmNotWriter for a device §10.6's rule
// does not let form the group, ErrGkmKeyMissing for one that does not hold the whole ladder, a newer generation that
// outran its form included, or asked with Resume where no re-form stands, ErrGkmWait when another re-form of the repo
// stands, which this device adopts at its next sync, or when the group moved past its form at every draft.
func (self *GkmGroupClient) ReformGroup(ctx context.Context, args *GkmReformArgs) (Id, error) {
	if args == nil || args.RepoId == (Id{}) {
		return Id{}, fmt.Errorf("%w: a re-form needs its repo", ErrGkmMalformed)
	}
	manager := self.manager(args.RepoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	return manager.reformInFlow(ctx, args)
}

// The keychain's re-form record, nil for none.
func (self *gkmGroupManager) reformRecord() (*gkmReformRecord, error) {
	encoded, err := self.client.getRecord(gkmRepoRecordName(self.repoId, "reform"))
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeGkmReformRecord(encoded)
}

// Keeps the re-form record, or with nil removes it.
func (self *gkmGroupManager) putReformRecord(record *gkmReformRecord) error {
	name := gkmRepoRecordName(self.repoId, "reform")
	if record == nil {
		return self.client.args.Secrets.Delete(name)
	}
	return self.client.args.Secrets.Put(name, record.encode())
}

// ReformGroup with the group's flow held.
func (self *gkmGroupManager) reformInFlow(ctx context.Context, args *GkmReformArgs) (Id, error) {
	client := self.client
	api, err := client.reformApi()
	if err != nil {
		return Id{}, err
	}
	state, err := client.currentState()
	if err != nil {
		return Id{}, err
	}
	if err := GkmFormSignerAllowed(state, self.repoId, client.args.SidecarId); err != nil {
		return Id{}, err
	}
	record, err := self.reformRecord()
	if err != nil {
		return Id{}, err
	}
	if record != nil && args.moved != nil {
		request, form := &protocol.GkmGroupReformRequest{}, &protocol.GroupForm{}
		if proto.Unmarshal(record.request, request) != nil || proto.Unmarshal(request.GetForm().GetBody(), form) != nil ||
			!bytes.Equal(form.GetMoved(), args.moved.Bytes()) {
			return Id{}, fmt.Errorf("%w: another GroupForm draft stands for the repo", ErrGkmReformRefused)
		}
	}
	if record == nil && !args.again && (args.Reseed || args.Resume) {
		// a group this device pins whose form stands at gkm was re-formed by an earlier call, or finished by a sync
		// (QD-1143): the groups step run again, or its second call after such a sync, drafts no second re-form
		if pins, err := client.repoPins(self.repoId); err == nil {
			// a repo evs has just made again is one gkm goes on answering 404 for, for as long as it keeps an answer it
			// gave another device before: no form stands, and the POST below has gkm read the repo's place again
			signed, err := client.placedServiceForm(ctx, self.repoId, Id{})
			if args.Resume && IsGkmStatus(err, http.StatusNotFound) {
				return Id{}, fmt.Errorf("%w: no re-form of the repo stands to resume: %w", ErrGkmKeyMissing, err)
			}
			if err != nil && !(args.Reseed && IsGkmStatus(err, http.StatusNotFound)) {
				return Id{}, err
			}
			if signed != nil {
				newest := &protocol.GroupForm{}
				if err := proto.Unmarshal(signed.GetBody(), newest); err == nil && bytes.Equal(newest.GetGroupId(), pins.groupId.Bytes()) {
					// held to its signer's admitted key before it stands for this device's group
					if args.moved != nil && !bytes.Equal(newest.GetMoved(), args.moved.Bytes()) {
						return Id{}, fmt.Errorf("%w: the standing form is not the carried group", ErrGkmReformRefused)
					}
					if _, err := client.parseVouchedForm(ctx, state, self.repoId, signed); err != nil {
						return Id{}, err
					}
					return pins.groupId, nil
				}
			}
		} else if !errors.Is(err, ErrGkmKeyMissing) {
			return Id{}, err
		}
		if args.Resume {
			return Id{}, fmt.Errorf("%w: no re-form of the repo stands to resume", ErrGkmKeyMissing)
		}
	}
	drawCount, redraftCount, repinned := 0, 0, false
	moved := args.moved
	for record == nil || record.phase == gkmReformPhasePosting {
		if record == nil {
			record, err = self.draftReform(ctx, state, moved)
			if err != nil {
				return Id{}, err
			}
			// persisted before the POST, so a kill resumes with the same bytes
			if err := self.putReformRecord(record); err != nil {
				return Id{}, err
			}
		}
		posted, outrun, err := self.postReform(ctx, api, state, record)
		if err != nil {
			return Id{}, err
		}
		switch posted {
		case gkmReformIdTaken:
			// the id is another repo's: this draft goes, with its group's state, and another is drawn
			if err := self.putReformRecord(nil); err != nil {
				return Id{}, err
			}
			record = nil
			drawCount += 1
			if max(1, client.settings.CreateGroupDrawCount) <= drawCount {
				return Id{}, fmt.Errorf("%w: every group id drawn was taken", ErrGkmWait)
			}
		case gkmReformOutrun:
			// postReform dropped the draft, whose form gkm never files: the group it re-forms holds gen/<outrun>, which
			// the next draft's ladder carries
			record = nil
			if client.settings.ReformRedraftCount <= redraftCount {
				return Id{}, fmt.Errorf("%w: the group it re-forms moved past its form at each of %d drafts", ErrGkmWait, redraftCount+1)
			}
			redraftCount += 1
			if state, err = client.currentState(); err != nil {
				return Id{}, err
			}
			if err := self.takeOutrunInFlow(ctx, state, outrun); err != nil {
				return Id{}, err
			}
		case gkmReformPinRefused:
			if repinned {
				return Id{}, fmt.Errorf("%w: gkm refused the GroupForm", ErrGkmNotWriter)
			}
			repinned = true
			// the draft was signed at a state gkm may no longer hold, by a try cut short long ago: it goes, and another
			// is drafted at this one, of the same carried ladder where its form names one
			request, form := &protocol.GkmGroupReformRequest{}, &protocol.GroupForm{}
			if proto.Unmarshal(record.request, request) != nil || proto.Unmarshal(request.GetForm().GetBody(), form) != nil {
				return Id{}, fmt.Errorf("%w: a re-form record's request", ErrGkmMalformed)
			}
			if moved, err = ParseGkmMovedLadder(form); err != nil {
				return Id{}, err
			}
			if err := self.putReformRecord(nil); err != nil {
				return Id{}, err
			}
			record = nil
		default:
			record.phase = gkmReformPhaseLadder
			if err := self.putReformRecord(record); err != nil {
				return Id{}, err
			}
		}
	}
	if record.phase == gkmReformPhaseLadder {
		if err := self.uploadLadder(ctx, api, record); err != nil {
			return Id{}, err
		}
		if err := self.adoptOwnReform(state, record); err != nil {
			return Id{}, err
		}
		record.phase = gkmReformPhaseFinishing
		if err := self.putReformRecord(record); err != nil {
			return Id{}, err
		}
	}
	if args.Reseed {
		// repo/ keying or deleted takes nothing more: the record stays, and the step's second call or a sync once
		// repo/ is active finishes
		return record.groupId, nil
	}
	if err := self.finishReformInFlow(ctx, record); err != nil {
		return Id{}, err
	}
	return record.groupId, nil
}

// Step 5 of a record at its finishing phase: the first generation that names the new group, with every delivery,
// unless this device already holds one past the form's there; then the record goes. A generation's claim gkm refuses
// while repo/ is not active answers ErrGkmWait, the record kept. The rotation resumes no draft an earlier try left past
// RotateDraftMaxAge, nor one of the old group a rotation before the re-form left (gkm_rotate.go's rotateDraft;
// QD-1147).
func (self *gkmGroupManager) finishReformInFlow(ctx context.Context, record *gkmReformRecord) error {
	top, err := self.client.newestHeldGeneration(self.repoId)
	if err != nil {
		return err
	}
	rotated := record.generation < top.generation.Rotate.GetGeneration() && bytes.Equal(top.generation.Rotate.GetGroupId(), record.groupId.Bytes())
	if !rotated {
		if _, err := self.rotateInFlow(ctx, GkmCauseRequest); err != nil {
			return err
		}
	}
	if err := self.runPendingInFlow(ctx, false); err != nil && !gkmRotationWaits(err) && !errors.Is(err, ErrGkmNotWriter) {
		return err
	}
	return self.putReformRecord(nil)
}

// The resume row of the file header, at a sync with the group's flow held (QD-1143): step 5 of this device's own
// re-form record at its finishing phase, run to its end, the record gone. A record at no phase or an earlier one is
// left as it is, and so is one whose repo this verified state shows deleted, which takes its form and ladder
// alone until it is restored (§10.8), or one tried less than a ReformResumeInterval ago by this clock. A try's error
// is step 5's, the record kept with the try's time.
func (self *gkmGroupManager) resumeReformInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	record, err := self.reformRecord()
	if err != nil || record == nil || record.phase != gkmReformPhaseFinishing {
		return err
	}
	if repo := state.Repo(self.repoId); repo == nil || !aclRepoRowStands(repo) {
		return nil
	}
	now := client.clock.Now()
	if !record.resumedAt.IsZero() {
		// a clock set back since the last try tries now rather than waiting out the difference
		since := now.Sub(record.resumedAt)
		if 0 <= since && since < client.settings.ReformResumeInterval {
			return nil
		}
	}
	// kept before the try, so neither a kill during it nor a restart brings the next one sooner
	record.resumedAt = now
	if err := self.putReformRecord(record); err != nil {
		return err
	}
	return self.finishReformInFlow(ctx, record)
}

// Step 1: the new group's id, its GroupForm and the whole POST forms request. The form is pinned at
// state, so its signer rule is held there, where every member judges it (gkmJudgeFormSigner): a redraft after an
// outrun drafts at a newer state than the call's first check, which may no longer allow this device, an owner-bound
// repo's list having dropped it since, say (QD-1191).
func (self *gkmGroupManager) draftReform(ctx context.Context, state GkmAuthView, moved *GkmMovedLadder) (*gkmReformRecord, error) {
	client := self.client
	if state.Repo(self.repoId) == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, self.repoId)
	}
	if err := GkmFormSignerAllowed(state, self.repoId, client.args.SidecarId); err != nil {
		return nil, err
	}
	if moved == nil {
		// another log's ladder goes up by a form that says so alone
		if err := self.checkRecordsLog(ctx, state); err != nil {
			return nil, err
		}
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return nil, err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return nil, err
	}
	generation := top.generation.Rotate.GetGeneration()
	if top.key == nil {
		return nil, fmt.Errorf("%w: generation %d is held without its key", ErrGkmKeyMissing, generation)
	}
	// the whole ladder, which no one can rebuild later: each Signed GenRotate below the newest
	for number := uint64(1); number < generation; number += 1 {
		if _, err := client.heldGeneration(self.repoId, number); err != nil {
			return nil, fmt.Errorf("%w: this device does not hold gen/%d to re-upload", ErrGkmKeyMissing, number)
		}
	}
	groupId := Id{}
	// never fails: a broken system generator crashes the program instead
	rand.Read(groupId[:])
	form := &protocol.GroupForm{
		RepoId: self.repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: pins.groupId.Bytes(), Generation: generation,
		// the state this device's right to re-form is judged at (QD-643)
		Auth: state.Pin(),
	}
	if moved != nil {
		form.Moved = moved.Bytes()
	}
	formBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(form)
	if err != nil {
		return nil, err
	}
	signedForm, err := gkmSign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, formBody, client.args.Sign)
	if err != nil {
		return nil, err
	}
	request, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GkmGroupReformRequest{Form: signedForm})
	if err != nil {
		return nil, err
	}
	return &gkmReformRecord{phase: gkmReformPhasePosting, groupId: groupId, generation: generation, request: request}, nil
}

// What a re-form's POST came to.
type gkmReformPost int

const (
	// the owner marker and the form stand
	gkmReformPosted gkmReformPost = iota
	// the owner marker holds another repo
	gkmReformIdTaken
	// the group the form re-forms holds a generation past the form's (QD-1187's void closing)
	gkmReformOutrun
	// gkm refused the form, whose pin is not this device's state's
	gkmReformPinRefused
)

// Step 2: POST forms with the record's bytes, sent again while its answer is lost. A form that lost its place to
// another re-form is dropped with its record, and answers ErrGkmWait. One refused because the group it re-forms holds
// a generation past the form's is dropped with its record too, and answers gkmReformOutrun with that generation: gkm's
// fence (QD-1186, QD-1187) voids a closing that finds one, a claim having landed first, or a refused claim having
// written it between the closing marker and its verdict, and no try of these bytes files the form after that.
func (self *gkmGroupManager) postReform(ctx context.Context, api GkmReformApi, state GkmAuthView, record *gkmReformRecord) (posted gkmReformPost, outrun uint64, err error) {
	client := self.client
	request := &protocol.GkmGroupReformRequest{}
	if err := proto.Unmarshal(record.request, request); err != nil {
		return gkmReformPosted, 0, fmt.Errorf("%w: a re-form record's request", ErrGkmMalformed)
	}
	for sendCount := 0; sendCount < max(1, client.settings.CommitSendCount); sendCount += 1 {
		testHookBarrier(gkmBarrierReformFormBefore, gkmPathId(record.groupId))
		err := api.Reform(ctx, self.repoId, request)
		testHookBarrier(gkmBarrierReformFormAfter, gkmPathId(record.groupId))
		gkmError, refused := GkmErrorOf(err)
		switch {
		case err == nil:
			return gkmReformPosted, 0, nil
		case refused && gkmError.Status == http.StatusConflict && len(gkmError.Winner) == 0:
			return gkmReformIdTaken, 0, nil
		case refused && gkmError.Status == http.StatusConflict:
			if generation := gkmReformOutrunBy(request, record.generation, gkmError.Winner); 0 < generation {
				if err := self.putReformRecord(nil); err != nil {
					return gkmReformPosted, 0, err
				}
				return gkmReformOutrun, generation, nil
			}
			// the repo's newest form is another's: that group stands, and this device adopts it at its next sync
			if err := self.putReformRecord(nil); err != nil {
				return gkmReformPosted, 0, err
			}
			return gkmReformPosted, 0, fmt.Errorf("%w: another re-form of the repo stands", ErrGkmWait)
		case refused && gkmError.Status == http.StatusForbidden:
			form := &protocol.GroupForm{}
			if err := proto.Unmarshal(request.GetForm().GetBody(), form); err != nil {
				return gkmReformPosted, 0, fmt.Errorf("%w: a re-form record's request", ErrGkmMalformed)
			}
			if !proto.Equal(form.GetAuth(), state.Pin()) {
				return gkmReformPinRefused, 0, nil
			}
			return gkmReformPosted, 0, fmt.Errorf("%w: gkm refused the GroupForm", ErrGkmNotWriter)
		case refused:
			return gkmReformPosted, 0, err
		case ctx.Err() != nil:
			return gkmReformPosted, 0, err
		case errors.Is(err, errGkmNoServiceToken):
			// no token could be had, after the call rode out api's gate lag and retried what may change (QD-1230):
			// nothing reached gkm, and the same bytes would meet the same refusal
			return gkmReformPosted, 0, err
		}
		// unknown: every write of the request is an If-None-Match create that equal bytes resume, so it goes again
	}
	return gkmReformPosted, 0, gkmUnanswered("the re-form")
}

// The generation a 409's winner names past generation, a re-form's own, in the group request's form re-forms: a
// Signed GenRotate of that group, as gkm's fence answers a voided closing with gen/<generation+1>; 0 for any other
// winner, another re-form's form among them. The statement is only read here: the generation is taken from gen/ as a
// sync takes it (takeOutrunInFlow), its signature and rotation checks with it.
func gkmReformOutrunBy(request *protocol.GkmGroupReformRequest, generation uint64, winner []byte) uint64 {
	form := &protocol.GroupForm{}
	signed := &bridge.Signed{}
	rotate := &protocol.GenRotate{}
	if proto.Unmarshal(request.GetForm().GetBody(), form) != nil || proto.Unmarshal(winner, signed) != nil ||
		signed.GetType() != uint32(bridge.SignedType_SIGNED_GEN_ROTATE) || proto.Unmarshal(signed.GetBody(), rotate) != nil {
		return 0
	}
	if len(form.GetPreviousGroupId()) == 0 || !bytes.Equal(rotate.GetGroupId(), form.GetPreviousGroupId()) ||
		!bytes.Equal(rotate.GetRepoId(), form.GetRepoId()) || rotate.GetGeneration() <= generation {
		return 0
	}
	return rotate.GetGeneration()
}

// What gkm holds past generation, the one this device holds newest, taken as a sync's refresh takes it: each judged by
// the rotation checks on its parent, opened by a delivery to this device (or held as this device's own claim, where its
// draft's commitment stands there), with the ladder walked below the newest. taken says the newest is held opened and
// unpoisoned. Not taken, with no error, is a group other than the one this device pins, a generation other than the
// newest it holds, none standing past it, or a read that failed. An error is a wait: a newer generation that fails its
// checks, whose check raised its own alarm; one this device cannot open or judge yet; or a store's failure.
func (self *gkmGroupManager) takeNewerGenerationsInFlow(ctx context.Context, state GkmAuthView, groupId Id, generation uint64) (taken bool, err error) {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return false, err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return false, err
	}
	if pins.groupId != groupId || top.generation.Rotate.GetGeneration() != generation {
		return false, nil
	}
	page, err := self.generationsPage(ctx, groupId, generation)
	if err != nil {
		if client.log.V(1).Enabled() {
			client.log.Infof("[gkm]gen/ past %d was not read after a refusal: %v", generation, err)
		}
		return false, nil
	}
	if len(page) == 0 {
		return false, nil
	}
	now := client.clock.Now()
	yield := client.newYield()
	for _, winner := range page {
		yield.step()
		top, err = client.newestHeldGeneration(self.repoId)
		if err != nil {
			return false, err
		}
		next := top.generation.Rotate.GetGeneration() + 1
		// this device's own claim, landed before a kill took its answer: the draft's commitment stands there
		if draft := self.storedDraft(); draft != nil && draft.generation.Rotate.GetGeneration() == next {
			body := &protocol.GenRotate{}
			if err := proto.Unmarshal(winner.GetBody(), body); err == nil && bytes.Equal(body.GetCommitment(), draft.generation.Rotate.GetCommitment()) {
				if _, err := self.claimed(draft); err != nil {
					return false, err
				}
				continue
			}
		}
		// held whatever its verdict, poisoned and alarmed by its own check where it fails; one held without its key
		// may still open from a newer one's link below
		if _, err := self.takeWinner(ctx, state, pins, top, winner, now); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
			return false, err
		}
		held, err := client.newestHeldGeneration(self.repoId)
		if err != nil {
			return false, err
		}
		if held.generation.Rotate.GetGeneration() != next {
			return false, fmt.Errorf("%w: gen/%d was not held", ErrGkmReplyInvalid, next)
		}
	}
	self.walkLadderForLater(ctx, state, groupId)
	newest, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return false, err
	}
	newestNumber := newest.generation.Rotate.GetGeneration()
	switch {
	case newestNumber <= generation:
		return false, nil
	case newest.poisoned:
		// R1: nothing is sealed to it, and the rotation past it comes first
		return false, fmt.Errorf("%w: gen/%d, past the refused generation %d, failed its checks", ErrGkmWait, newestNumber, generation)
	case newest.key == nil:
		// asked for late as it was taken
		return false, fmt.Errorf("%w: %w: no delivery of gen/%d, past the refused generation %d, reached this device yet", ErrGkmWait, ErrGkmKeyMissing, newestNumber, generation)
	}
	return true, nil
}

// The generation outrun of the group this device pins, which a re-form's form did not carry, and any past it, taken as
// a sync's refresh takes them (takeNewerGenerationsInFlow), so the next draft's form and ladder carry them. An error
// is a wait: a generation that fails its checks, ErrGkmKeyMissing for one no delivery of which reached this device
// yet, which it asked for late, or none past the form's served, as while another re-form's closing stands.
func (self *gkmGroupManager) takeOutrunInFlow(ctx context.Context, state GkmAuthView, outrun uint64) error {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return err
	}
	if top.generation.Rotate.GetGeneration() < outrun {
		if _, err := self.takeNewerGenerationsInFlow(ctx, state, pins.groupId, top.generation.Rotate.GetGeneration()); err != nil {
			return err
		}
		if top, err = client.newestHeldGeneration(self.repoId); err != nil {
			return err
		}
	}
	switch newest := top.generation.Rotate.GetGeneration(); {
	case newest < outrun:
		return fmt.Errorf("%w: gen/%d, past the re-form's generation, was not served", ErrGkmWait, outrun)
	case top.poisoned:
		return fmt.Errorf("%w: gen/%d failed its checks", ErrGkmWait, newest)
	case top.key == nil:
		return fmt.Errorf("%w: no delivery of gen/%d reached this device yet", ErrGkmKeyMissing, newest)
	}
	return nil
}

// Step 3: gen/1 to gen/<g> as this device holds them, ascending, LadderBatchCount a call. A call sent again finds
// its own bytes and succeeds.
func (self *gkmGroupManager) uploadLadder(ctx context.Context, api GkmReformApi, record *gkmReformRecord) error {
	client := self.client
	batchCount := uint64(max(1, client.settings.LadderBatchCount))
	yield := client.newYield()
	for first := uint64(1); first <= record.generation; first += batchCount {
		request := &protocol.GkmLadderRequest{}
		for number := first; number < first+batchCount && number <= record.generation; number += 1 {
			yield.step()
			held, err := client.heldGeneration(self.repoId, number)
			if err != nil {
				return err
			}
			request.Generations = append(request.Generations, held.generation.Signed)
		}
		landed := false
		for sendCount := 0; !landed; sendCount += 1 {
			if max(1, client.settings.CommitSendCount) <= sendCount {
				return gkmUnanswered("the ladder from generation %d", first)
			}
			barrierKey := gkmPathId(record.groupId) + ":" + strconv.FormatUint(first, 10)
			testHookBarrier(gkmBarrierReformLadderBefore, barrierKey)
			err := api.UploadLadder(ctx, self.repoId, record.groupId, request)
			testHookBarrier(gkmBarrierReformLadderAfter, barrierKey)
			gkmError, refused := GkmErrorOf(err)
			switch {
			case err == nil:
				landed = true
			case refused && gkmError.Status == http.StatusConflict:
				// other bytes stand at a generation of this device's own new group
				client.alarm(&GkmAlarm{Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: record.groupId, Generation: first, Reason: GkmRefusalChain, Detail: "a re-formed group's ladder holds another statement"})
				return fmt.Errorf("%w: the ladder holds another statement at or past generation %d", ErrGkmReformRefused, first)
			case refused && gkmError.Status == http.StatusForbidden:
				return fmt.Errorf("%w: gkm refused the ladder from generation %d", ErrGkmWait, first)
			case refused:
				return err
			case ctx.Err() != nil:
				return err
			case errors.Is(err, errGkmNoServiceToken):
				// no token could be had, after the call rode out api's gate lag and retried what may change (QD-1230):
				// nothing reached gkm, and the same bytes would meet the same refusal
				return err
			}
		}
	}
	return nil
}

// Moves a repo's pins to the group a verified re-form made (plan-KEYS-reform-ladder rule 8): a new group id, the
// generation pin (g, C_g) as it stands, which the caller has held to the new group's ladder. The one place a pinned
// group changes; advancePins refuses it.
func (self *GkmGroupClient) movePinsToReform(repoId Id, form *gkmVerifiedForm) error {
	stored, err := self.repoPins(repoId)
	if err != nil {
		return err
	}
	next := *stored
	next.groupId = form.groupId
	if err := self.args.Secrets.Put(gkmFormRecordName(repoId), form.signedBytes); err != nil {
		return err
	}
	if err := self.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), next.encode()); err != nil {
		return err
	}
	self.pinsMoved(repoId, stored, &next)
	self.checkReaderKey()
	return nil
}

// Moves a depositor's pins along the GenRotates it verified from its pin to newest, which names a re-formed group
// (the file header's depositor row): the caller held the statement at its pin to the pinned commitment and each one
// since to its parent's commitment and its signer's key, and judged newest by the rotation checks. One this would not
// raise moves only as advancePins allows.
func (self *GkmGroupClient) movePinsAlongChain(repoId Id, newest *GkmGeneration) error {
	stored, err := self.repoPins(repoId)
	if err != nil {
		return err
	}
	rotate := newest.Rotate
	edit := func(pins *gkmRepoPins) {
		pins.groupId = Id(rotate.GetGroupId())
		pins.generation = rotate.GetGeneration()
		pins.commitment = bytes.Clone(rotate.GetCommitment())
	}
	if rotate.GetGeneration() <= stored.generation {
		return self.advancePins(repoId, edit)
	}
	next := *stored
	edit(&next)
	if err := self.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), next.encode()); err != nil {
		return err
	}
	self.pinsMoved(repoId, stored, &next)
	return nil
}

// Step 4: this device's own pins to the group it formed.
func (self *gkmGroupManager) adoptOwnReform(state GkmAuthView, record *gkmReformRecord) error {
	client := self.client
	request := &protocol.GkmGroupReformRequest{}
	if err := proto.Unmarshal(record.request, request); err != nil {
		return fmt.Errorf("%w: a re-form record's request", ErrGkmMalformed)
	}
	form, err := gkmParseGroupForm(state, self.repoId, request.GetForm())
	if err != nil {
		return err
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return err
	}
	if pins.groupId == form.groupId {
		// a resumed re-form whose pins already moved
		return nil
	}
	return self.takeForm(state, form, form.moved != nil)
}

// Moves the repo's pins to form's group (movePinsToReform), and where its forms carried the ladder here from another
// log, names state's as the records' own. A cut between leaves records with no log named, which the next flow judges by
// the form's pin.
func (self *gkmGroupManager) takeForm(state GkmAuthView, form *gkmVerifiedForm, carried bool) error {
	client := self.client
	if carried {
		if err := self.dropOtherLogWait(); err != nil {
			return err
		}
		if err := client.args.Secrets.Delete(gkmLogRecordName(self.repoId)); err != nil {
			return err
		}
	}
	if err := client.movePinsToReform(self.repoId, form); err != nil {
		return err
	}
	if log := gkmStateLog(state); carried && log != nil {
		return client.putRecordsLog(self.repoId, log)
	}
	return nil
}

// The member's row of the file header, for one repo: adopted says this device's pins moved to a re-formed group.
// ErrGkmReformRefused, alarmed, for a re-form that fails its checks; ErrGkmWait while the new group's ladder has not
// reached its form's generation.
func (self *GkmGroupClient) AdoptReform(ctx context.Context, repoId Id) (adopted bool, err error) {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return false, err
	}
	return manager.adoptReformInFlow(ctx, state)
}

// AdoptReform with the group's flow held.
func (self *gkmGroupManager) adoptReformInFlow(ctx context.Context, state GkmAuthView) (bool, error) {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if record, err := self.reformRecord(); err != nil || record != nil {
		// this device's own re-form is under way: ReformGroup moves its pins
		return false, err
	}
	signed, err := client.serviceForm(ctx, self.repoId, Id{})
	if err != nil {
		return false, err
	}
	if signed == nil {
		return false, nil
	}
	newestBody := &protocol.GroupForm{}
	if err := proto.Unmarshal(signed.GetBody(), newestBody); err != nil {
		return false, fmt.Errorf("%w: a GroupForm", ErrGkmReplyInvalid)
	}
	newestGroupId, err := IdFromBytes(newestBody.GetGroupId())
	if err != nil {
		return false, fmt.Errorf("%w: a GroupForm's group", ErrGkmReplyInvalid)
	}
	if newestGroupId == pins.groupId {
		return false, nil
	}
	refuse := func(reason GkmRefusalReason, generation uint64, signerId Id, detail string) (bool, error) {
		client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: newestGroupId, Generation: generation,
			SidecarId: signerId, Reason: reason, Detail: detail,
		})
		return false, fmt.Errorf("%w: %s", ErrGkmReformRefused, detail)
	}

	followed, err := client.followedMove(state, self.repoId)
	if err != nil {
		return false, err
	}

	// the forms from this device's group to the newest, each verified and its signer held to §10.6's rule
	var newest *gkmVerifiedForm
	// the forms that carry another log's ladder, the nearest to this device's group last, and each one's state there,
	// nil for a form this device signed whose log it keeps no state of
	var carried []*gkmVerifiedForm
	var sources []GkmAuthView
	wantGroupId := newestGroupId
	// Brent's cycle check needs one checkpoint even across a long chain of re-forms.
	checkpoint, interval, walked := newestGroupId, uint64(1), uint64(0)
	for signed != nil && wantGroupId != pins.groupId {
		form, err := client.parseFormBefore(ctx, state, self.repoId, signed, newest)
		if err != nil {
			if errors.Is(err, ErrGkmAuthentication) || errors.Is(err, ErrGkmMalformed) {
				return refuse(GkmRefusalSigner, 0, Id{}, "a GroupForm that does not verify")
			}
			return false, err
		}
		verdict, err := gkmJudgeFormSigner(state, self.repoId, form)
		if err != nil {
			// a pin above this device's tip waits for the log
			return false, err
		}
		if verdict.Refused {
			return false, client.refuseForm(self.repoId, form, verdict)
		}
		if form.previousGroupId == (Id{}) {
			break
		}
		if newest == nil {
			newest = form
		}
		if form.moved != nil && !followed.goesOnIn(form) {
			source, err := client.checkCarrier(self.repoId, form)
			if errors.Is(err, ErrGkmNotWriter) || errors.Is(err, ErrGkmNoRepo) {
				return refuse(GkmRefusalSigner, form.generation, form.signerId, gkmCarrierRefusal)
			}
			if err != nil {
				return false, err
			}
			carried, sources = append(carried, form), append(sources, source)
		}
		wantGroupId = form.previousGroupId
		if wantGroupId == pins.groupId || wantGroupId == checkpoint {
			break
		}
		walked++
		if walked == interval {
			checkpoint, interval, walked = wantGroupId, interval*2, 0
		}
		signed, err = client.serviceForm(ctx, self.repoId, wantGroupId)
		if err != nil {
			return false, err
		}
	}
	if newest == nil || wantGroupId != pins.groupId {
		return refuse(GkmRefusalChain, 0, Id{}, "the repo's newest GroupForm does not re-form the group this device holds")
	}
	if err := self.checkFormLog(ctx, state, carried); err != nil {
		return false, err
	}
	// the pin never falls: a re-former that held fewer generations than this device cannot carry it over
	if newest.generation < pins.generation {
		return refuse(GkmRefusalChain, newest.generation, newest.signerId, "a re-form below this device's generation pin")
	}

	// the new group's ladder, against what this device has cached: each statement chained to the one below it, and
	// byte for byte the one this device holds wherever it holds one (rule 6), so a statement gkm altered at a
	// generation this device cached is refused even where its commitment was kept
	var floor *bridge.AuthPin
	var belowCommitment []byte
	since := uint64(0)
	yield := client.newYield()
	for since < newest.generation {
		var page []*bridge.Signed
		var err error
		if newest.moved == nil {
			page, err = self.generationsPage(ctx, newest.groupId, since)
		} else {
			var reply *protocol.GkmGenerationsReply
			reply, err = client.movedLadderPage(ctx, self.repoId, newest.groupId, since)
			page = reply.GetGenerations()
		}
		if err != nil {
			return false, err
		}
		if len(page) == 0 {
			return false, fmt.Errorf("%w: the re-formed group's ladder has reached generation %d of %d", ErrGkmWait, since, newest.generation)
		}
		for _, signed := range page {
			yield.step()
			since += 1
			if newest.generation < since {
				break
			}
			rotate := &protocol.GenRotate{}
			if err := proto.Unmarshal(signed.GetBody(), rotate); err != nil || rotate.GetGeneration() != since || !bytes.Equal(rotate.GetRepoId(), self.repoId.Bytes()) {
				return refuse(GkmRefusalChain, since, newest.signerId, "a ladder statement out of place")
			}
			if 1 < since && !bytes.Equal(rotate.GetParentCommitment(), belowCommitment) {
				return refuse(GkmRefusalChain, since, newest.signerId, "a ladder statement that does not chain from the one below it")
			}
			belowCommitment = rotate.GetCommitment()
			for index, form := range carried {
				if form.generation != since || sources[index] == nil {
					continue
				}
				// the carried ladder ends in the log it comes from, no further than this device knows that log
				standing := gkmPinStanding(sources[index], rotate.GetAuth())
				if errors.Is(standing, ErrGkmAuthOffChain) {
					return refuse(GkmRefusalChain, since, form.signerId, "a carried ladder that ends off the log it comes from")
				}
				if errors.Is(standing, ErrGkmAuthAhead) {
					return false, fmt.Errorf("%w: gen/%d of a carried ladder", standing, since)
				}
			}
			if newest.moved != nil {
				raw, err := gkmSignedBytes(signed)
				if err != nil {
					return false, err
				}
				if _, err := client.parseMovedGeneration(ctx, self.repoId, newest, since, raw, signed); err != nil {
					return false, err
				}
			}
			held, err := client.heldGeneration(self.repoId, since)
			switch {
			case err == nil:
				if !proto.Equal(held.generation.Signed, signed) {
					return refuse(GkmRefusalChain, since, newest.signerId, "the ladder's statement is not the one this device holds")
				}
				if since == newest.generation {
					floor = held.generation.Rotate.GetAuth()
				}
			case errors.Is(err, ErrGkmKeyMissing) && since == newest.generation:
				if newest.moved != nil {
					floor = newest.auth
					continue
				}
				// past this device's own pin, the refresh verifies and judges each statement on its parent; the
				// form's own generation, whose pin floors the new group's first commit, is verified here first
				namedGroupId, err := IdFromBytes(rotate.GetGroupId())
				if err != nil {
					return refuse(GkmRefusalChain, since, newest.signerId, "a ladder statement that names no group")
				}
				signedBytes, err := gkmSignedBytes(signed)
				if err != nil {
					return false, err
				}
				generation, err := ParseGenRotate(signedBytes, namedGroupId, since, GkmIdentityKeys(state))
				if err != nil {
					if errors.Is(err, ErrGkmAuthentication) || errors.Is(err, ErrGkmMalformed) {
						return refuse(GkmRefusalSigner, since, newest.signerId, "the form's generation does not verify")
					}
					return false, err
				}
				floor = generation.Rotate.GetAuth()
			case errors.Is(err, ErrGkmKeyMissing):
			default:
				return false, err
			}
		}
	}
	if newest.moved != nil {
		floor = newest.auth
	}
	if floor == nil || floor.GetVersion() == 0 || len(floor.GetChain()) != gkmAuthChainByteCount {
		return refuse(GkmRefusalChain, newest.generation, newest.signerId, "the ladder's last statement carries no pin")
	}
	if err := self.takeForm(state, newest, 0 < len(carried)); err != nil {
		return false, err
	}
	return true, nil
}
