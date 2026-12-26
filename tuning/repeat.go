//go:build !ios_extension && !sidecar_http

package tuning

import (
	"context"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// What URnetwork's own runs of a claim say (§55.8): tuned against release on the check tasks and on fresh ones, written
// after the claim came in. The claim holds where the verdict is better. Where it is can't tell, more fresh tasks are
// added, not rounds. Only a claim of better settings for a model it names can be repeated. Nothing here signs or ships
// anything.
func Repeat(ctx context.Context, settings *Settings, claim *Claim, check []*bench.Task, fresh []*bench.Task, runs []*Run) (*Result, error) {
	if claim.Unlisted() || claim.Unfinished || claim.Result.Verdict != paired.Better {
		return nil, fmt.Errorf("%w: it is information only", ErrClaim)
	}
	release, tuned := claim.Result.Release.Arm, claim.Result.Tuned.Arm
	if len(fresh) == 0 {
		return nil, fmt.Errorf("%w: a claim is repeated on tasks written after it", ErrClaim)
	}
	tasks := slices.Concat(check, fresh)
	played := map[Key]*Run{}
	for _, run := range runs {
		played[run.Key] = run
	}
	if keys := missing(played, tasks, 1, settings.ClaimRounds, []Arm{release, tuned}); 0 < len(keys) {
		return nil, fmt.Errorf("%w: %d runs are missing", ErrClaim, len(keys))
	}
	result := &Result{Tried: []*Tried{}}
	if err := result.judge(ctx, settings, settings.ClaimRule, settings.ClaimCareful, tasks, played, release, tuned, settings.ClaimRounds); err != nil {
		return nil, err
	}
	switch {
	case result.Verdict == paired.Better && goodputOf(played, fresh, settings.ClaimRounds, tuned) <= goodputOf(played, fresh, settings.ClaimRounds, release):
		result.Verdict, result.Reason = paired.NoBetter, ReasonPublicOnly
	case result.Reason == ReasonCareful && settings.ClaimTaskMaxCount <= len(tasks):
		result.Verdict = paired.NoBetter
	}
	return result, nil
}
