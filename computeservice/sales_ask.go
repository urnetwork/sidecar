// How a program that sells credit asks whether a network can spend it: the question behind each service registered with
// controller.RegisterComputeSpendableService (sales_answer.go has the rest, and who answers). The three services are
// one read: ComputeSalesOpen asks this source once for one page or payment, whatever number of services it holds.
//
// Most questions are one GET. An answer older than RefreshAge is used and asked for again at the same time, so a
// network someone looks at keeps one that is fresh. Without an answer that may be used the seller asks and waits for
// WaitTimeout, unless no broker answers at all. One question stands for a network at a time, and no network asks
// nothing.
//
// A payment opens only on an answer under PayMaxAge old. A price page may show one up to ShowMaxAge old, so it does not
// turn to closed because a broker was slow once; whoever pays from it is asked about again. Neither outlives what the
// broker read it from.

package computeservice

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

// No broker answered whether the network can spend credit, so it is not sold any.
var ErrComputeSalesUnanswered = errors.New("compute sales: no broker answered whether the network can spend credit")

// The same, where no broker has said for AnsweringTtl that it answers.
var errComputeSalesNoBroker = errors.Join(ErrComputeSalesUnanswered, controller.ErrComputeSpendableNowhere)

// One service as a program that sells asks for it.
type computeSalesAsked struct {
	name string
}

var _ controller.ComputeSpendableSourced = (*computeSalesAsked)(nil)

// See controller.ComputeSpendableService.
func (self *computeSalesAsked) Spendable(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	spendable, err := computeSalesAnswers.Spendable(env, ctx, networkId, controller.ComputeSalesPay)
	return spendable[self.name], err
}

// See controller.ComputeSpendableSourced.
func (self *computeSalesAsked) Source() (controller.ComputeSpendableSource, string) {
	return computeSalesAnswers, self.name
}

// The service that the Compute plans promise, as a program that sells asks for it.
type computePlanSalesAsked struct {
	*computeSalesAsked
}

var _ controller.ComputePlanService = (*computePlanSalesAsked)(nil)

// See controller.ComputePlanService: the brokers' answer about the plans, from the one read of the network's.
func (self *computePlanSalesAsked) RunsWithPlan(env operator.Env, ctx context.Context, networkId operator.Id, use controller.ComputeSalesUse) (bool, error) {
	spendable, err := computeSalesAnswers.Spendable(env, ctx, networkId, use)
	return spendable[ComputeSalesPlans], err
}

// The brokers' answers, which every service of this package is read from.
var computeSalesAnswers = &computeSalesSource{settings: DefaultComputeSalesSettings()}

// See the file header. Safe for concurrent use.
type computeSalesSource struct {
	settings *ComputeSalesSettings
}

// See controller.ComputeSpendableSource and the file header.
func (self *computeSalesSource) Spendable(env operator.Env, ctx context.Context, networkId operator.Id, use controller.ComputeSalesUse) (map[string]bool, error) {
	if networkId == (operator.Id{}) {
		return nil, ErrComputeSalesUnanswered
	}
	redis, err := env.Redis()
	if err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	maxAge := self.settings.PayMaxAge
	if use == controller.ComputeSalesShow {
		maxAge = self.settings.ShowMaxAge
	}
	answer, age, err := self.read(ctx, redis, clock, sidecar.Id(networkId))
	if err != nil {
		return nil, err
	}
	if answer != nil && age <= maxAge {
		if self.settings.RefreshAge < age {
			// a question that does not reach a broker is asked again by the next reader
			self.ask(ctx, redis, sidecar.Id(networkId))
		}
		return answer.spendable(clock.Now()), nil
	}
	if _, answering, err := redis.Get(ctx, ComputeSalesAnsweringRedisKey()); err != nil {
		return nil, err
	} else if !answering {
		return nil, errComputeSalesNoBroker
	}
	waited := clock.After(self.settings.WaitTimeout)
	for ended := false; !ended; {
		if err := self.ask(ctx, redis, sidecar.Id(networkId)); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-waited:
			// one last look
			ended = true
		case <-clock.After(self.settings.PollInterval):
		}
		answer, age, err = self.read(ctx, redis, clock, sidecar.Id(networkId))
		if err != nil {
			return nil, err
		}
		if answer != nil && age <= maxAge {
			return answer.spendable(clock.Now()), nil
		}
	}
	return nil, ErrComputeSalesUnanswered
}

// The network's answer and its age, nil where none stands or it is from further ahead of this clock than
// ClockSkewMax.
func (self *computeSalesSource) read(ctx context.Context, redis operator.Redis, clock operator.Clock, networkId sidecar.Id) (*computeSalesAnswer, time.Duration, error) {
	value, found, err := redis.Get(ctx, ComputeSalesRedisKey(networkId))
	if err != nil || !found {
		return nil, 0, err
	}
	answer := &computeSalesAnswer{}
	if err := json.Unmarshal(value, answer); err != nil {
		return nil, 0, err
	}
	age := clock.Now().Sub(time.UnixMilli(answer.AtMs))
	if age < -self.settings.ClockSkewMax {
		return nil, 0, nil
	}
	return answer, age, nil
}

// Asks the brokers for a newer answer, unless a question for the network stands.
func (self *computeSalesSource) ask(ctx context.Context, redis operator.Redis, networkId sidecar.Id) error {
	_, err := redis.SetIfAbsent(ctx, ComputeSalesQuestionRedisKey(networkId), []byte("1"), self.settings.QuestionTtl)
	return err
}

// The services that say yes at now.
func (self *computeSalesAnswer) spendable(now time.Time) map[string]bool {
	spendable := map[string]bool{}
	for name, untilMs := range self.UntilMs {
		if now.UnixMilli() < untilMs {
			spendable[name] = true
		}
	}
	return spendable
}
