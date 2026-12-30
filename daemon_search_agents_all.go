//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// Every network at once, asked for by an agent's shell.
var errDaemonSearchAllPerson = errors.New("an agent searches one network at a time: name it with --network. A person can search all of theirs in their own terminal")

// search_agents over every network the daemon hosts (§16.10's scope and agents rows): each network's own answer, by its
// own engine, reader and rights, its groups named by their network, the active ones first and then the newest, cut to
// the call's limit together. The networks share the call's wait: each takes an even part of what is left when its turn
// comes, so a slow one leaves the later ones theirs. No group joins two networks. The filters of every network's
// credentials hold over each answer, and untrusted text taints the caller's runs in all of them first
// (daemonSearchLegs).
func daemonSearchAgentsAll(ctx context.Context, call *DaemonCall, params *daemonSearchAgentsParams,
	envOf func(*DaemonCall) (*SearchTools, *SearchToolEnv, error), matcherOf func(*DaemonCall, *SearchToolEnv) error) (*SearchAgentsToolResult, error) {
	if params.Network != "" || len(params.Repos) != 0 {
		return nil, ErrSearchToolArguments
	}
	if len(call.Networks) == 0 {
		return nil, ErrSidecarSearchUnavailable
	}
	networkIds, legs, err := daemonSearchLegs(ctx, call, envOf, matcherOf)
	if err != nil {
		return nil, err
	}
	first := legs[0].tools
	wait, err := first.wait(params.WaitMs)
	if err != nil {
		return nil, err
	}
	limit, err := searchToolCount(params.Limit, first.settings.GroupCount, first.settings.GroupMaxCount)
	if err != nil {
		return nil, err
	}
	clock := first.engine.clock
	deadline := clock.Now().Add(wait)
	result := &SearchAgentsToolResult{Groups: []*SearchToolGroup{}, Complete: true, Trust: string(SearchTrustOwn)}
	for i, leg := range legs {
		args := params.SearchAgentsToolArgs
		args.Limit = limit
		left := max(0, deadline.Sub(clock.Now())) / time.Duration(len(legs)-i)
		leftMs := int(left.Milliseconds())
		args.WaitMs = &leftMs
		part, err := leg.tools.Agents(ctx, leg.env, &args)
		if err != nil {
			return nil, err
		}
		for _, group := range part.Groups {
			group.Network = networkIds[i].String()
		}
		result.Groups = append(result.Groups, part.Groups...)
		result.Counts.add(part.Counts)
		result.Counts.UntrustedWithheld += part.Counts.UntrustedWithheld
		result.Complete = result.Complete && part.Complete
		result.Tainted = result.Tainted || part.Tainted
		result.Trust = string(searchTrustMin(SearchTrust(result.Trust), SearchTrust(part.Trust)))
	}
	slices.SortStableFunc(result.Groups, func(a *SearchToolGroup, b *SearchToolGroup) int {
		if a.Active != b.Active {
			if a.Active {
				return -1
			}
			return 1
		}
		// RFC 3339 in UTC, to the second: its text orders as its time does
		return strings.Compare(b.LastActivity, a.LastActivity)
	})
	result.Groups = result.Groups[:min(len(result.Groups), limit)]
	return result, nil
}
