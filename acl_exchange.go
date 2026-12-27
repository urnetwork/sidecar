//go:build !ios_extension

// The token exchange's repo scopes (§7.8, owner decision 2): which repo:<id>:deposit|r|rw|admin capabilities api's
// exchange grants a sidecar for an evs or gkm token, from §8's rows in the newest verified projection. TEAM's exchange
// (TEAM-M2-15, TEAM-M6-10) calls this as its ExchangeScopeSource, adds §7.8's own refusals and its recovery: scope,
// stamps proj_v, and mints. The table is AclState.EvsAccess's, so the exchange grants exactly what evs and gkm then
// honor (D-ACL-21):
//
//	r        the sidecar reads the repo
//	rw       it writes it; on the config, evs rw only for config writers, gkm rw for every member device but a
//	         read_only one (§7.9's commit row, §10.6), so an ephemeral sidecar gets no config rw at either (FS-19)
//	admin    it administers the repo; in the team directory only the consented, not-read-only config writers, its
//	         creator while it is one (§8.10, §16.11); on the config every config writer, at evs and gkm (QD-894), §7.9's
//	         bootstrap sidecar being the first of them
//
// The config repo's row is the state's own, from the Genesis (acl_state.go, QD-719): no rows hold one, and its scopes
// answer in every state.
//	deposit  §8 gives it deposit, or it writes a repo that takes deposits (QD-1173), or it reads an owner-bound
//	         repo it does not write (§16.8's receipts)
//
// A repo whose newest RepoDelete stands unrestored takes one scope, admin, and only for its standing admins (§11.12's
// refused row, QD-880): EvsAccess gives them admin alone there, so their r, rw and deposit are refused with everyone
// else's every scope, and the admin token is what §11.12's DELETE and restore take. A RepoRestore brings the table
// above back.
//
// A read_only sidecar gets only r and the receipt deposit, whatever else it is (D-TEAM-24), the deposit only in an
// owner-bound repo it reads, where receipts go (QD-1183); in a team network every admitted sidecar but a read_only one
// gets the directory's rw. A forward_only client (§7.4), which acts as its sidecar, gets only repo:<config_repo_id>:r,
// and only while that sidecar's forwarding Delegation is live (§7.9's forwarding row, owner decision 197), whatever its
// sidecar reads.
//
// One token carries at most RepoScopeMaxCount repo: scopes, §7.8's 64, keeping its bearer under the lb's 8 KiB header
// line, and a request for more is refused whole. A scope that is not repo:<id>:<role> is not this table's: it is refused here, and the
// exchange judges §7.8's other scopes before it asks. A subject that is no sidecar holds no repo scope. A scope's id may
// be in either of ParseId's forms; a granted scope is returned as it was asked.
//
// The feedback audience (DESIGN-COMPUTE §28.10, §28.11; FB section 5; SUP-M13-08) takes no repo scope but its own,
// by who asks (AclFeedbackScopes), and names the member whose support thread the token files in:
//
//	a member's device   an untagged, consented device of a member, neither read_only nor paired: feedback:send,
//	                    feedback:auto, feedback:read:own and feedback:read:member (scope=member, its member's whole
//	                    conversation), filed in its member's thread
//	an agents' enclave  a bit-3 incarnation inside its admission, consented through its sponsor's admission signer, is
//	                    one of its sponsor's devices (CO-43): the same scopes, filed in its sponsor's thread
//	a tagged sidecar    with a live sponsor: feedback:send and feedback:read:own (scope=mine), filed in its sponsor's
//	                    thread; none while it has no sponsor (§28.11)
//	the indexer enclave the network's, admitted with the two enclave tags and no member under the enclaves feature:
//	                    feedback:auto alone, FB section 10.3's enumerated reports under the network's grant, in no
//	                    member's thread
//
// Refused whole: a read_only device (D-TEAM-24 lists no support among what it may do), a paired device (D-ACL-29), a
// forwarding client, an unconsented device, and anything with no member (an untagged admission whose member left, a
// tagged one with no sponsor); and any sidecar the state does not hold in standing: revoked, parked, suspended or past
// its not_after.
//
// A network that keeps its own storage has no state at our servers (D-ACL-26), so api tells its senders by its record of
// the client, by the same table (AclFeedbackSenderGrant; server's exchange_scopes.go), and what that record can't say,
// read_only or paired, the device itself asks its own log before it asks for a token (support_token_own_log.go).
//
// Not on the ios_extension leg, whose forwarding role mints no token. Pure: nothing here does I/O or reads a clock.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// §7.8's limits on one exchange, which api and every service that reads a token hold alike (QD-702): the protocol's
// values, so changing one is a protocol change no deployment makes on one side alone. AclExchangeScopes reads
// DefaultAclExchangeSettings(); threading each side's own instance through it is the review phase's settings sweep
// (QD-706).
type AclExchangeSettings struct {
	// The most repo: scopes one token carries: 64 (§7.8). Positive.
	RepoScopeMaxCount int
}

// §7.8's values. A fresh value each call.
func DefaultAclExchangeSettings() *AclExchangeSettings {
	return &AclExchangeSettings{
		RepoScopeMaxCount: 64,
	}
}

// The scope prefix every repo capability starts with (§7.8).
const aclExchangeRepoScopePrefix = "repo:"

// A request the table cannot judge as a whole: more repo scopes than one token carries, or no state.
var ErrAclExchangeScope = errors.New("acl exchange: invalid scope request")

// One exchange's ask of the rows.
type AclExchangeRequest struct {
	// The sidecar the client is bound to, whose rights the rows hold. Zero for a client bound to none, which gets no
	// repo scope.
	SidecarId Id
	// Which service the token is for. Only evs and gkm take repo scopes.
	Audience AclTokenAudience
	// The scopes as asked, each once.
	Scopes []string
	// The client is forward_only (§7.4).
	ForwardOnly bool
	// The time the exchange judges at, api's clock.
	Now time.Time
}

// What the table grants.
type AclExchangeGrant struct {
	// The granted scopes, a subset of the request's, in its order.
	Scopes []string
	// The scopes asked and not granted, in the request's order.
	Refused []string
	// The log position the scopes came from: the token's proj_v.
	ProjVersion uint64
}

// The scope a role names, as §7.8 spells it after repo:<id>:.
func aclExchangeRoleRight(role string) AclEvsRights {
	switch role {
	case "deposit":
		return AclEvsDeposit
	case "r":
		return AclEvsRead
	case "rw":
		return AclEvsWrite
	case "admin":
		return AclEvsAdmin
	}
	return 0
}

// One repo scope parsed, false for a scope that is not repo:<id>:<role> with a role §7.8 names.
func parseAclExchangeRepoScope(scope string) (Id, AclEvsRights, bool) {
	rest, ok := strings.CutPrefix(scope, aclExchangeRepoScopePrefix)
	if !ok {
		return Id{}, 0, false
	}
	idText, role, ok := strings.Cut(rest, ":")
	if !ok {
		return Id{}, 0, false
	}
	right := aclExchangeRoleRight(role)
	if right == 0 {
		return Id{}, 0, false
	}
	repoId, err := ParseId(idText)
	if err != nil || repoId == (Id{}) {
		return Id{}, 0, false
	}
	return repoId, right, true
}

// The scopes the newest verified state grants the request: the table above, each scope judged alone, so one refused
// scope refuses only itself. ErrAclExchangeScope for a request over RepoScopeMaxCount repo scopes, or with no state.
func AclExchangeScopes(state *ConfigState, request *AclExchangeRequest) (*AclExchangeGrant, error) {
	if state == nil || request == nil {
		return nil, fmt.Errorf("%w: no state or no request", ErrAclExchangeScope)
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAclExchangeScope, err)
	}
	repoScopeCount := 0
	for _, scope := range request.Scopes {
		if strings.HasPrefix(scope, aclExchangeRepoScopePrefix) {
			repoScopeCount += 1
		}
	}
	if settings := DefaultAclExchangeSettings(); settings.RepoScopeMaxCount < repoScopeCount {
		return nil, fmt.Errorf("%w: %d repo scopes, over %d", ErrAclExchangeScope, repoScopeCount, settings.RepoScopeMaxCount)
	}

	grant := &AclExchangeGrant{Scopes: []string{}, Refused: []string{}, ProjVersion: state.Pin().GetVersion()}
	audienceTakesRepos := request.Audience == AclTokenAudienceEvs || request.Audience == AclTokenAudienceGkm
	configRepoId, _ := IdFromBytes(state.Genesis().GetConfigRepoId())
	forwardingLive := request.ForwardOnly && request.SidecarId != (Id{}) && state.ForwardingDelegation(request.SidecarId) != nil
	for _, scope := range request.Scopes {
		repoId, right, ok := parseAclExchangeRepoScope(scope)
		granted := ok && audienceTakesRepos && request.SidecarId != (Id{})
		if granted && request.ForwardOnly {
			// a forwarding client reads the config alone, while its sidecar's forwarding Delegation is live
			granted = forwardingLive && repoId == configRepoId && right == AclEvsRead
		}
		if granted {
			access := acl.EvsAccess(AclSidecarSubject(request.SidecarId), repoId, request.Audience, request.Now)
			granted = access.Rights.Has(right)
		}
		if granted {
			grant.Scopes = append(grant.Scopes, scope)
		} else {
			grant.Refused = append(grant.Refused, scope)
		}
	}
	return grant, nil
}

// The feedback audience's scopes (FB section 5, DESIGN-COMPUTE §28.10): identifiers both ends spell alike.
const (
	// Posts the conversation's messages, tiers human, released and agent, their follow-ups and attachments; looks up a
	// client_ref and deletes the sender's own items.
	AclFeedbackScopeSend = "feedback:send"
	// FB section 10.3's enumerated report, the auto tier's closed schema alone.
	AclFeedbackScopeAuto = "feedback:auto"
	// scope=mine: the items the token's sidecar sent and their events.
	AclFeedbackScopeReadOwn = "feedback:read:own"
	// scope=member: the whole conversation of the token's member, for a member's device.
	AclFeedbackScopeReadMember = "feedback:read:member"
)

// Who asks for a feedback token, as the service files and reads its posts.
type AclFeedbackSender int

const (
	// An untagged, consented device of a member.
	AclFeedbackSenderDevice AclFeedbackSender = iota + 1
	// An agents' enclave's incarnation, one of its sponsor's devices (CO-43).
	AclFeedbackSenderEnclave
	// A tagged sidecar with a live sponsor (§28.11).
	AclFeedbackSenderTagged
	// The network's indexer enclave, which sends enumerated reports alone.
	AclFeedbackSenderIndexer
)

// The feedback scopes each sender may hold, in the order a grant lists them.
var aclFeedbackSenderScopes = map[AclFeedbackSender][]string{
	AclFeedbackSenderDevice:  {AclFeedbackScopeSend, AclFeedbackScopeAuto, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember},
	AclFeedbackSenderEnclave: {AclFeedbackScopeSend, AclFeedbackScopeAuto, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember},
	AclFeedbackSenderTagged:  {AclFeedbackScopeSend, AclFeedbackScopeReadOwn},
	AclFeedbackSenderIndexer: {AclFeedbackScopeAuto},
}

// The feedback audience refused to the asker whole: no scope of it, whatever was asked.
var ErrAclFeedbackRefused = errors.New("acl exchange: no feedback token for this sidecar")

// What the feedback table grants.
type AclFeedbackGrant struct {
	// The granted scopes, a subset of the request's, in its order.
	Scopes []string
	// The scopes asked and not granted, in the request's order.
	Refused []string
	// Who asks.
	Sender AclFeedbackSender
	// The member whose thread the token files in: the device's member, an enclave's or a tagged sidecar's sponsor; zero
	// for the indexer enclave, whose reports are the network's.
	MemberId Id
	// The log position the answer came from: the token's proj_v.
	ProjVersion uint64
}

// The feedback scopes the newest verified state grants the request, per the file header's table, each scope judged
// alone. ErrAclFeedbackRefused when the asker takes no feedback token; ErrAclExchangeScope for no state, no request or
// another audience.
func AclFeedbackScopes(state *ConfigState, request *AclExchangeRequest) (*AclFeedbackGrant, error) {
	if state == nil || request == nil || request.Audience != AclTokenAudienceFeedback {
		return nil, fmt.Errorf("%w: no state, no request or not the feedback audience", ErrAclExchangeScope)
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAclExchangeScope, err)
	}
	if request.ForwardOnly || request.SidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: a forwarding client or a client bound to no sidecar", ErrAclFeedbackRefused)
	}
	sender, memberId, err := aclFeedbackSender(state, acl, request.SidecarId, request.Now)
	if err != nil {
		return nil, err
	}
	grant := AclFeedbackSenderGrant(sender, memberId, request.Scopes)
	grant.ProjVersion = state.Pin().GetVersion()
	return grant, nil
}

// What the table grants sender of the scopes it asks, each judged alone, in memberId's thread: for a caller that knows
// who asks, with no log position.
func AclFeedbackSenderGrant(sender AclFeedbackSender, memberId Id, scopes []string) *AclFeedbackGrant {
	allowed := aclFeedbackSenderScopes[sender]
	grant := &AclFeedbackGrant{Scopes: []string{}, Refused: []string{}, Sender: sender, MemberId: memberId}
	for _, scope := range scopes {
		if slices.Contains(allowed, scope) && !slices.Contains(grant.Scopes, scope) {
			grant.Scopes = append(grant.Scopes, scope)
		} else {
			grant.Refused = append(grant.Refused, scope)
		}
	}
	return grant
}

// Who the sidecar is to the feedback service at now, and whose thread it files in, or ErrAclFeedbackRefused.
func aclFeedbackSender(state *ConfigState, acl *AclState, sidecarId Id, now time.Time) (AclFeedbackSender, Id, error) {
	sidecar := acl.sidecarState(sidecarId)
	if sidecar == nil || sidecar.facts == nil || sidecar.facts.Row == nil {
		return 0, Id{}, fmt.Errorf("%w: the state holds no admission of the sidecar", ErrAclFeedbackRefused)
	}
	nowMs := now.UnixMilli()
	row := sidecar.facts.Row
	standing := !sidecar.revoked && !sidecar.parked && !sidecar.suspended && (sidecar.notAfterMs == 0 || nowMs < sidecar.notAfterMs)
	switch {
	case !standing:
		return 0, Id{}, fmt.Errorf("%w: the sidecar is not in standing", ErrAclFeedbackRefused)
	case sidecar.readOnly:
		return 0, Id{}, fmt.Errorf("%w: a read_only device", ErrAclFeedbackRefused)
	case sidecar.paired:
		return 0, Id{}, fmt.Errorf("%w: a paired device", ErrAclFeedbackRefused)
	}
	if configRowEnclave(row) {
		// an agents' enclave's incarnation: its sponsor's device while EvsMember holds it so (inside its admission, its
		// sponsor's admission signer consented)
		if acl.EvsMember(sidecarId, sidecar.memberId, now) {
			return AclFeedbackSenderEnclave, sidecar.memberId, nil
		}
		return 0, Id{}, fmt.Errorf("%w: an enclave incarnation outside its admission", ErrAclFeedbackRefused)
	}
	if enclave, ok := ConfigRowEnclaveAdmission(row); ok && !enclave.Agents {
		if !state.AuthFeatureOn(AuthFeatureEnclaves) || 0 < len(row.GetMemberId()) || row.GetCapabilities() != 0 {
			return 0, Id{}, fmt.Errorf("%w: an indexer admission outside the enclaves feature", ErrAclFeedbackRefused)
		}
		return AclFeedbackSenderIndexer, Id{}, nil
	}
	if !sidecar.valid || sidecar.memberGone {
		return 0, Id{}, fmt.Errorf("%w: no member", ErrAclFeedbackRefused)
	}
	if sidecar.tagged {
		sponsorId, ok := state.Sponsor(sidecarId)
		if !ok {
			return 0, Id{}, fmt.Errorf("%w: a tagged sidecar with no sponsor", ErrAclFeedbackRefused)
		}
		return AclFeedbackSenderTagged, sponsorId, nil
	}
	if sidecar.memberId == (Id{}) || !acl.sidecarConsented(sidecar) {
		return 0, Id{}, fmt.Errorf("%w: an unconsented device", ErrAclFeedbackRefused)
	}
	return AclFeedbackSenderDevice, sidecar.memberId, nil
}
