//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The session search a desktop app asks of ur daemon for the member its own sign-in names, as SearchSessionsForMember
// answers it in an app's own process. A hosted network has no member replica, so the member is held to the daemon's
// verified scope (member_team_scope.go) before the vault is read and again before the answer leaves:
//
//	harness.runs_search_member  {network, member, query}: network is the id of the hosted network and member the id of
//	                            its enrolled member. Another member, another network, or an enrollment that moved while
//	                            the search ran answers nothing. The person's read alone, as harness.runs_search's is

package sidecar

import (
	"context"
	"errors"
	"strings"
)

// The method's name.
const HarnessDaemonMethodRunsSearchMember = "harness.runs_search_member"

// harness.runs_search_member's params, each of them required.
type HarnessRunsSearchMemberParams struct {
	Network string `json:"network"`
	Member  Id     `json:"member"`
	Query   string `json:"query"`
}

// Serves the person's app query for the member it is signed in as. underHarness checks the actual peer across the
// daemon's hosted networks.
func HarnessRunsSearchMemberDaemonMethod(underHarness func(context.Context, *DaemonCall) bool) *DaemonMethod {
	return &DaemonMethod{
		Name:    HarnessDaemonMethodRunsSearchMember,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if !harnessPersonCall(ctx, call, underHarness) {
				return nil, ErrHarnessPersonOnly
			}
			params := &HarnessRunsSearchMemberParams{}
			// the network is the one the app is paired with, never a project's default or the only one hosted
			if err := harnessDaemonParams(call, params); err != nil || params.Member == (Id{}) || params.Network != call.Network ||
				!ToolIdNames(params.Network, call.NetworkId) || strings.TrimSpace(params.Query) == "" {
				return nil, errHarnessDaemonParams
			}
			result, err := call.Sidecar.searchHostedMemberSessions(ctx, call.NetworkId, params.Member, params.Query)
			if err != nil {
				return nil, err
			}
			return result, nil
		},
	}
}

// Searches the vault of memberId, who must be the enrolled member of a network this daemon hosts, for as long as that
// enrollment stands under the configuration it was read with.
func (self *Sidecar) searchHostedMemberSessions(ctx context.Context, networkId Id, memberId Id, query string) (*SessionSearchResult, error) {
	return sessionSearchOfOneState(ctx, self.settings.Session, func() (*SessionSearchResult, error) {
		return self.searchHostedMemberSessionsOnce(ctx, networkId, memberId, query)
	})
}

// One search of searchHostedMemberSessions, whose answer is discarded where its state moved.
func (self *Sidecar) searchHostedMemberSessionsOnce(ctx context.Context, networkId Id, memberId Id, query string) (*SessionSearchResult, error) {
	owner, err := self.settleMemberTeamScope(ctx, self.captureDaemonMemberTeamScope, memberId)
	if err != nil {
		if errors.Is(err, ErrMemberTeamScopeRefused) {
			return nil, errSessionSearchVault
		}
		return nil, err
	}
	if owner.NetworkId() != networkId {
		return nil, errSessionSearchVault
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	scope, err := record.SessionReader().searchScope()
	if err != nil {
		return nil, err
	}
	if scope.member != memberId || scope.device != owner.owner.identity.SidecarId {
		return nil, errSessionSearchVault
	}
	if !sessionSearchPinsMatch(scope.auth.Pin(), owner.state.Pin()) {
		return nil, errSessionSearchSnapshot
	}
	storage, err := self.sessionSearchStorage(record)
	if err != nil {
		return nil, err
	}
	scope.files = self.sessionMemberFileSearch()
	result, _, err := storage.searchForPerson(ctx, &SessionSearchFilter{Query: query}, &scope)
	if err != nil {
		return nil, err
	}
	testHookBarrier("session.search.member.delivery.before", "daemon")
	if !owner.SettledCurrent(ctx) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errSessionSearchSnapshot
	}
	return result, nil
}
