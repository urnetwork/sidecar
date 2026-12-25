// The Checkout a network's compute tier was last opened with on Stripe (DESIGN-COMPUTE §48.6): what a second ask, of the
// same phone whose answer was lost or of another device, closes or takes up, so one tier is paid for once.
//
//	{cmp_<network_id>}:s   the session, the member who opened it, and the tier and price it sells, in its network's slot
//	                       for the time its host sets: past the session's own end and the time a change repeats
//	                       (ComputeStripeSettings.CheckoutExpireTime and TierChangeRepeatTime, 70 minutes together)
//
// It is written before the session's url is answered, so no session anybody can pay is missing from it while its Redis
// keeps it; with none here the host lists the network's sessions at Stripe. What it says is where to look: whether the
// session is open, paid or over is Stripe's to answer.

package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A Checkout session of a compute tier.
type ComputeTierSession struct {
	SessionId string      `json:"session_id"`
	MemberId  operator.Id `json:"member_id"`
	// The tier's word and its price a month.
	Tier         string `json:"tier"`
	PriceNanoUsd int64  `json:"price_nano_usd"`
}

// The network's last Checkout of a tier: {cmp_<network_id>}:s.
func ComputeTierSessionKey(networkId operator.Id) string {
	return ComputeProjectionKey(networkId) + ":s"
}

// Records session as networkId's last, for keepTime.
func ComputeTierSessionPut(ctx context.Context, redis operator.Redis, networkId operator.Id, session *ComputeTierSession, keepTime time.Duration) error {
	if session.SessionId == "" || session.MemberId == (operator.Id{}) || session.Tier == "" || session.PriceNanoUsd <= 0 || keepTime <= 0 {
		return errors.New("compute tier session: a session names its id, member, tier and price")
	}
	value, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := redis.Set(ctx, ComputeTierSessionKey(networkId), value, keepTime); err != nil {
		return fmt.Errorf("compute tier session: %w", err)
	}
	return nil
}

// networkId's last session, nil for none.
func ComputeTierSessionGet(ctx context.Context, redis operator.Redis, networkId operator.Id) (*ComputeTierSession, error) {
	value, found, err := redis.Get(ctx, ComputeTierSessionKey(networkId))
	if err != nil {
		return nil, fmt.Errorf("compute tier session: %w", err)
	}
	session := &ComputeTierSession{}
	if !found || json.Unmarshal(value, session) != nil || session.SessionId == "" {
		return nil, nil
	}
	return session, nil
}
