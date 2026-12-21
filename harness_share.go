//go:build !ios_extension && !sidecar_http

// The Team share of harness models and model servers (DESIGN-MCP.md §51.11, "Within a Team, by the member's grant";
// Q-AG-6, R-AG-12, D-AG-17; AGENT-18, AGENT-19): a member may share a connected harness's login, or a model server
// they run, with their own network's agents and with their Team's members' agents, by a grant of DESIGN §8 to the
// session's offer or the server's port, so it is listed, revocable at once and recorded.
//
// HarnessShare is one such grant as the run tools read it (mcp/tools_harness_run.go): harness_models lists it to an
// agent it admits, naming the login's kind, and harness_run refuses a model no admitting share reaches. Admits is the
// rule, the same wherever a share is read:
//
//	team     only within the owner's Team: a network outside any Team, and any other Team, is never reached
//	members  all of the Team's members' agents, or the members named
//	ends     at its expiry, at its revocation, and when the owner leaves the Team, at once
//	terms    a harness login's share names the login's kind, and exists only once the owner was shown that the
//	         vendor's terms apply to every use and that a consumer subscription shared across a Team may break them
//	         (CO-52's Q-HARN-17 disclosure, widened); the owner decides
//
// A share carries no price and is never resold: nothing here, nor any catalog or price list, prices or lists it.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// What a share offers: a connected harness's login, or a model server's port.
const (
	HarnessShareKindHarness     = "harness"
	HarnessShareKindModelServer = "model_server"
)

// A harness login's kind, which the share names and harness_models shows (§51.11's "The login's kind").
const (
	HarnessShareLoginConsumer = "consumer_subscription"
	HarnessShareLoginTeam     = "team_plan"
	HarnessShareLoginApiKey   = "api_key"
)

// One member's grant of a harness login or a model server to their Team's members' agents.
type HarnessShare struct {
	// The DESIGN §8 grant it is, which revokes it.
	GrantId Id
	// The owner's Team: the share reaches no other.
	TeamId Id
	// The member who granted it, and their name as the Team's roster shows it (untrusted display text).
	OwnerMemberId Id
	OwnerName     string
	Kind          string
	// For a harness login: its kind, and the harness and model it offers (harness/<binary>/<model>).
	LoginKind string
	Harness   string
	// The model as harness_run names it.
	Model   string
	Efforts []string
	// The device and the session's or server's label (untrusted display text).
	Device string
	Label  string
	// The Team's members whose agents it reaches; empty reaches every member's.
	MemberIds []Id
	Expires   time.Time
	Revoked   bool
	// The owner was shown the vendor-terms notice for LoginKind before granting.
	TermsShown bool
}

// Why a share does not reach an agent, or is no share at all.
var (
	ErrHarnessShareInvalid    = errors.New("a share names its grant, Team, owner, kind, model and expiry")
	ErrHarnessShareTerms      = errors.New("a harness login's share names the login's kind and is granted only after the vendor-terms notice")
	ErrHarnessShareNoTeam     = errors.New("shared models reach only the members of the owner's Team: this network is in no Team")
	ErrHarnessShareOtherTeam  = errors.New("shared models never reach another Team")
	ErrHarnessShareNotGranted = errors.New("the owner's grant does not name this member's agents")
	ErrHarnessShareEnded      = errors.New("the owner's grant has ended")
	ErrHarnessShareNone       = errors.New("no grant reaches this model: its owner grants it, on their own device")
)

// Whether the share is whole: its grant, Team, owner, kind, model and expiry, and for a harness login a known login kind
// whose notice the owner was shown.
func (self *HarnessShare) Check() error {
	if self == nil || self.GrantId == (Id{}) || self.TeamId == (Id{}) || self.OwnerMemberId == (Id{}) || self.Model == "" ||
		self.Expires.IsZero() {
		return ErrHarnessShareInvalid
	}
	switch self.Kind {
	case HarnessShareKindHarness:
		if !slices.Contains([]string{HarnessShareLoginConsumer, HarnessShareLoginTeam, HarnessShareLoginApiKey}, self.LoginKind) ||
			!self.TermsShown {
			return ErrHarnessShareTerms
		}
	case HarnessShareKindModelServer:
	default:
		return ErrHarnessShareInvalid
	}
	return nil
}

// Whether the share reaches an agent of memberId, a member of teamId (nil for a network in no Team), at now, as the
// file header says: nil, or why not.
func (self *HarnessShare) Admits(teamId *Id, memberId Id, now time.Time) error {
	if err := self.Check(); err != nil {
		return err
	}
	switch {
	case teamId == nil:
		return ErrHarnessShareNoTeam
	case *teamId != self.TeamId:
		return ErrHarnessShareOtherTeam
	case self.Revoked || !now.Before(self.Expires):
		return fmt.Errorf("%w: %s", ErrHarnessShareEnded, self.GrantId)
	case 0 < len(self.MemberIds) && !slices.Contains(self.MemberIds, memberId) && memberId != self.OwnerMemberId:
		return ErrHarnessShareNotGranted
	}
	return nil
}

// The shares among shares that reach an agent of memberId in teamId at now, in their order; the owner's leaving the
// Team ends theirs, which a source shows by dropping them or by the owner's Team no longer being teamId.
func HarnessSharesAdmitting(shares []*HarnessShare, teamId *Id, memberId Id, now time.Time) []*HarnessShare {
	admitted := []*HarnessShare{}
	for _, share := range shares {
		if share.Admits(teamId, memberId, now) == nil {
			admitted = append(admitted, share)
		}
	}
	return admitted
}

// The share that reaches model for an agent of memberId in teamId at now; else why none does: the nearest refusal
// among the shares of that model, or ErrHarnessShareNone.
func HarnessShareFor(shares []*HarnessShare, model string, teamId *Id, memberId Id, now time.Time) (*HarnessShare, error) {
	var refused error
	for _, share := range shares {
		if share.Model != model {
			continue
		}
		err := share.Admits(teamId, memberId, now)
		if err == nil {
			return share, nil
		}
		if refused == nil {
			refused = err
		}
	}
	if refused != nil {
		return nil, refused
	}
	return nil, ErrHarnessShareNone
}
