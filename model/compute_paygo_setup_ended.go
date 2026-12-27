// What came of the last pay as you go setup that a person finished on Stripe's page (DESIGN-COMPUTE §48.9; compute-6).
//
// A finished setup can be of no use any more: two pages were open and the other one was finished first, it was turned
// off meanwhile, the network's plan is another one, or the card can't be billed. Its event is answered, since no
// repeat would change that, and here stands why, for the pages that show pay as you go. It is a note for a person and
// decides nothing, so it is in Redis alone and ends by its age:
//
//	{cmp_<network_id>}:paygo   "<the time it was finished, in Unix ms>:<refusal>", the refusal empty for a setup that
//	                           is used, for one that was opened since, and once it was turned off
//
// Stripe repeats and reorders events, so the setup finished last holds, and one of the same time stays as it is.

package model

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Why a finished setup isn't used, as the API names it.
type ComputePaygoRefusal string

const (
	ComputePaygoRefusalNone ComputePaygoRefusal = ""
	// The settings or the network's plan changed after the setup was opened.
	ComputePaygoRefusalChanged ComputePaygoRefusal = "changed"
	// It left no card that can be billed.
	ComputePaygoRefusalCard ComputePaygoRefusal = "card"
)

// Another writer was faster at every try.
var errComputePaygoSetupEnded = errors.New("compute paygo: what came of a setup was not written")

// Tries of one write against others.
const computePaygoSetupEndedAttemptCount = 4

// {cmp_<network_id>}:paygo.
func computePaygoSetupEndedKey(networkId operator.Id) string {
	return ComputeProjectionKey(networkId) + ":paygo"
}

// A value of the key. ok is false for one that this package doesn't write.
func parseComputePaygoSetupEnded(value []byte) (finishMs int64, refusal ComputePaygoRefusal, ok bool) {
	msText, refusalText, found := strings.Cut(string(value), ":")
	finishMs, err := strconv.ParseInt(msText, 10, 64)
	if !found || err != nil {
		return 0, ComputePaygoRefusalNone, false
	}
	return finishMs, ComputePaygoRefusal(refusalText), true
}

// Writes what came of the setup finished at finishTime, unless one finished then or later stands.
func ComputePaygoSetupEnded(ctx context.Context, redis operator.Redis, settings *ComputeLedgerSettings, networkId operator.Id, refusal ComputePaygoRefusal, finishTime time.Time) error {
	key := computePaygoSetupEndedKey(networkId)
	value := []byte(strconv.FormatInt(finishTime.UnixMilli(), 10) + ":" + string(refusal))
	for range computePaygoSetupEndedAttemptCount {
		standing, found, err := redis.Get(ctx, key)
		if err != nil {
			return err
		}
		set := false
		if !found {
			set, err = redis.SetIfAbsent(ctx, key, value, settings.PaygoSetupEndedMaxAge)
		} else if standingMs, _, ok := parseComputePaygoSetupEnded(standing); ok && finishTime.UnixMilli() <= standingMs {
			return nil
		} else {
			set, err = redis.CompareAndSet(ctx, key, standing, value, settings.PaygoSetupEndedMaxAge)
		}
		if err != nil || set {
			return err
		}
	}
	return errComputePaygoSetupEnded
}

// Why the setup that a person finished last isn't used, none where it is or where nothing is known of it.
func ComputePaygoSetupRefused(ctx context.Context, redis operator.Redis, networkId operator.Id) (ComputePaygoRefusal, error) {
	value, found, err := redis.Get(ctx, computePaygoSetupEndedKey(networkId))
	if err != nil || !found {
		return ComputePaygoRefusalNone, err
	}
	_, refusal, _ := parseComputePaygoSetupEnded(value)
	return refusal, nil
}
