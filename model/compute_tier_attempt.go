// A compute tier's change on Stripe, from its first try until Stripe's answer is sure (DESIGN-COMPUTE §9.5's D-BAL-8,
// §48.6): which change it is, the id its idempotency key is made of and the time its metadata carries.
//
//	{cmp_<network_id>}:t   the network's last change, beside its ledger keys in its slot, for the repeat time its host
//	                       sets (ComputeStripeSettings.TierChangeRepeatTime, 10 minutes)
//
// Stripe answers one idempotency key with one answer for a day and refuses it for a request with other parameters. So a
// repeat of the same change, sent while the first may still run at Stripe, must carry the first one's key and its time,
// and charges once; a change Stripe refused, and one made again after another, must carry a key of its own. The key's
// loss with its Redis is no debt lost: what stands is the subscription Stripe holds, which every change reads first.

package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One change of a network's compute tier on Stripe.
type ComputeTierAttempt struct {
	// What the change's idempotency key is made of, its own.
	AttemptId operator.Id `json:"attempt_id"`
	// The subscription changed, the word of the plan it leaves (a tier's, or Pro's) and of the tier it moves to.
	SubscriptionId string `json:"subscription_id"`
	From           string `json:"from"`
	To             string `json:"to"`
	// When it was first tried, in Unix milliseconds: what the subscription's metadata says of the change.
	TimeMs int64 `json:"time_ms"`
}

// Whether other is the same change, tried within of this one. Two hosts' clocks differ, so a repeat may carry an
// earlier time than the change it repeats.
func (self *ComputeTierAttempt) repeats(other *ComputeTierAttempt, within time.Duration) bool {
	age := time.Duration(self.TimeMs-other.TimeMs) * time.Millisecond
	return self.SubscriptionId == other.SubscriptionId && self.From == other.From && self.To == other.To && age.Abs() < within
}

// The network's last change of tier on Stripe: {cmp_<network_id>}:t.
func ComputeTierAttemptKey(networkId operator.Id) string {
	return ComputeProjectionKey(networkId) + ":t"
}

// Begins attempt, networkId's change of tier, and answers the one to send: the same change begun within repeatTime
// before, whose answer may be outstanding, else attempt itself, which takes the place of any other change. Two of the
// same change begun at once are answered the same one.
func ComputeTierAttemptBegin(ctx context.Context, redis operator.Redis, networkId operator.Id, attempt *ComputeTierAttempt, repeatTime time.Duration) (*ComputeTierAttempt, error) {
	if attempt.AttemptId == (operator.Id{}) || attempt.SubscriptionId == "" || attempt.TimeMs <= 0 || repeatTime <= 0 {
		return nil, errors.New("compute tier attempt: an attempt names its id, subscription and time")
	}
	key := ComputeTierAttemptKey(networkId)
	value, err := json.Marshal(attempt)
	if err != nil {
		return nil, err
	}
	for {
		set, err := redis.SetIfAbsent(ctx, key, value, repeatTime)
		if err != nil {
			return nil, fmt.Errorf("compute tier attempt: %w", err)
		}
		if set {
			return attempt, nil
		}
		held, found, err := redis.Get(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("compute tier attempt: %w", err)
		}
		if !found {
			// ended or expired meanwhile
			continue
		}
		standing := &ComputeTierAttempt{}
		if err := json.Unmarshal(held, standing); err == nil && attempt.repeats(standing, repeatTime) {
			return standing, nil
		}
		set, err = redis.CompareAndSet(ctx, key, held, value, repeatTime)
		if err != nil {
			return nil, fmt.Errorf("compute tier attempt: %w", err)
		}
		if set {
			return attempt, nil
		}
	}
}

// Ends attempt, which Stripe refused and changed nothing for, so the next try of the same change is one of its own. A
// later change that took its place stays.
func ComputeTierAttemptEnd(ctx context.Context, redis operator.Redis, networkId operator.Id, attempt *ComputeTierAttempt) error {
	value, err := json.Marshal(attempt)
	if err != nil {
		return err
	}
	if _, err := redis.CompareAndDelete(ctx, ComputeTierAttemptKey(networkId), value); err != nil {
		return fmt.Errorf("compute tier attempt: %w", err)
	}
	return nil
}
