// ur search --verify fetch (§16.10's match and cli rows; D-MCP-22): the possible hits of each page are opened, as reads
// of those files, and checked against the query by the daemon's search.verify, on the search's own control session.
//
//	says     stderr first says how many files it opens, that the storage service sees which, never the query, and that
//	         one in a vault or mailbox of somebody else's leaves its owner a read receipt (§16.8). It is said for every
//	         search, since a hit doesn't say whose repo it is in
//	page     a hit whose text holds the query is confirmed, with a line of its text; one whose text does not is left out
//	         of the page and its counts; one that nobody opened stays possible, and stderr says why
//	never    near hits, which a corrected word found, and stubs, whose text the page withholds
//	groups   the hits a group shows are checked; a group that loses its last hit goes
//
// An agent's shell opens no more than the agent's own file tools do: the daemon asks the same rules.

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar"
)

// What a page's check asks the daemon with: one search.verify call.
type urSearchVerifyCall func(params *sidecar.DaemonSearchVerifyParams) (*sidecar.SearchVerifyResult, error)

// Whether a check opens the hit.
func urSearchVerifies(hit *sidecar.SearchToolHit) bool {
	return hit != nil && !hit.Stub && hit.Match == "possible" && hit.HitId != ""
}

// Checks result's possible hits in place, a few a call, each network's on its own.
func urSearchVerify(ctx context.Context, cli *urCli, untrusted string, result *sidecar.SearchToolResult, call urSearchVerifyCall) error {
	networkHits := map[string][]string{}
	networks := []string{}
	asked := map[string]bool{}
	count := 0
	take := func(hits []*sidecar.SearchToolHit) {
		for _, hit := range hits {
			if !urSearchVerifies(hit) || asked[hit.Network+" "+hit.HitId] {
				continue
			}
			asked[hit.Network+" "+hit.HitId] = true
			if networkHits[hit.Network] == nil {
				networks = append(networks, hit.Network)
			}
			networkHits[hit.Network] = append(networkHits[hit.Network], hit.HitId)
			count += 1
		}
	}
	take(result.Hits)
	for _, group := range result.Groups {
		take(group.Top)
	}
	if count == 0 {
		return nil
	}
	fmt.Fprintf(cli.stderr, "opening %d possible matches to check them: the storage service can see which files are read, never the search. "+
		"In a vault or mailbox that somebody else owns, each file opened leaves its owner a read receipt\n", count)
	hitMaxCount := sidecar.DefaultSearchVerifySettings().HitMaxCount
	answers := map[string]*sidecar.SearchVerifyHit{}
	for _, network := range networks {
		for hits := networkHits[network]; 0 < len(hits); {
			if err := ctx.Err(); err != nil {
				return err
			}
			answer, err := call(&sidecar.DaemonSearchVerifyParams{
				Network: network, SearchVerifyArgs: sidecar.SearchVerifyArgs{Hits: hits[:min(len(hits), hitMaxCount)], Untrusted: untrusted},
			})
			if err != nil {
				return err
			}
			if len(answer.Hits) == 0 || len(hits) < len(answer.Hits) {
				return errors.New("the daemon answered for other matches than it was asked")
			}
			// the rest is asked again: a call answers what it read in its time
			hits = hits[len(answer.Hits):]
			result.Status.Tainted = result.Status.Tainted || answer.Tainted
			for _, hit := range answer.Hits {
				answers[network+" "+hit.HitId] = hit
			}
		}
	}
	// a hit that a group and the page both show is one hit, counted once
	counted := map[string]bool{}
	unopened := map[string]int{}
	apply := func(hits []*sidecar.SearchToolHit) []*sidecar.SearchToolHit {
		kept := []*sidecar.SearchToolHit{}
		for _, hit := range hits {
			key := ""
			if hit != nil {
				key = hit.Network + " " + hit.HitId
			}
			answer := answers[key]
			if answer == nil || !urSearchVerifies(hit) {
				kept = append(kept, hit)
				continue
			}
			first := !counted[key]
			counted[key] = true
			switch answer.State {
			case sidecar.SearchVerifyConfirmed:
				hit.Match, hit.By = "confirmed", "text"
				if answer.Snippet != "" {
					hit.Snippet = answer.Snippet
				}
				if first {
					result.Counts.Possible -= 1
					result.Counts.Confirmed += 1
				}
			case sidecar.SearchVerifyDropped:
				if first {
					result.Counts.Possible -= 1
				}
				continue
			default:
				if first {
					unopened[answer.Reason] += 1
				}
			}
			kept = append(kept, hit)
		}
		return kept
	}
	result.Hits = apply(result.Hits)
	groups := []*sidecar.SearchToolGroup{}
	for _, group := range result.Groups {
		topCount := len(group.Top)
		group.Top = apply(group.Top)
		if group.HitCount -= topCount - len(group.Top); 0 < group.HitCount {
			groups = append(groups, group)
		}
	}
	if result.Groups != nil {
		result.Groups = groups
	}
	result.Counts.Possible = max(0, result.Counts.Possible)
	for _, reason := range slices.Sorted(maps.Keys(unopened)) {
		fmt.Fprintln(cli.stderr, urSearchSafe(fmt.Sprintf("%d not opened: %s", unopened[reason], reason)))
	}
	return nil
}
