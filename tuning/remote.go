//go:build !ios_extension && !sidecar_http && !js

package tuning

// remote.go -- this computer's tuning for the person at another device of theirs (DESIGN-COMPUTE.md, 55.16). What they saw there and said
// yes to comes along with every start: a start or a go that could cost more than that is refused, and its limit is never
// above what this computer itself expects at most. Sending a result and removing one stay here.

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/urnetwork/sidecar"
)

// Lets the person's other devices ask for target's tunings, until Release.
func (self *Service) Serve(target *sidecar.Sidecar) {
	target.SetHarnessTune(func(ctx context.Context, call *sidecar.HarnessTuneCall) (*sidecar.HarnessTuneReply, error) {
		return self.Remote(ctx, target, call)
	})
}

// Answers one method for the person at another device of theirs. That it is that person is the link's to know.
func (self *Service) Remote(ctx context.Context, target *sidecar.Sidecar, call *sidecar.HarnessTuneCall) (*sidecar.HarnessTuneReply, error) {
	params := &Params{}
	if 0 < len(call.Params) && jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, errParams
	}
	answer, err := self.remote(ctx, target, call.Method, params)
	if err != nil {
		for id, refusal := range refusals {
			if errors.Is(err, refusal) {
				return &sidecar.HarnessTuneReply{Refusal: id}, nil
			}
		}
		return nil, err
	}
	data, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	return &sidecar.HarnessTuneReply{Answer: data}, nil
}

func (self *Service) remote(ctx context.Context, target *sidecar.Sidecar, method string, params *Params) (any, error) {
	open, err := self.tuner(target)
	if err != nil {
		return nil, err
	}
	tuner, ok := open.(*Tuner)
	if !ok {
		return nil, errParams
	}
	switch method {
	case MethodModels:
		return modelViews(ctx, target)
	case MethodEstimate:
		subject, estimate, err := tuner.Estimate(ctx, params.Model)
		if err != nil {
			return nil, err
		}
		return &EstimateView{Subject: withoutPrice(subject), Estimate: estimate}, nil
	case MethodStatus:
		// the link carries one call at a time, so nothing waits on it
		now := *params
		now.After = nil
		status, err := tuner.status(ctx, &now, nil)
		if err != nil {
			return nil, err
		}
		if params.After != nil && *params.After == status.Revision {
			return &StatusView{Revision: status.Revision}, nil
		}
		for i, view := range status.Tunings {
			status.Tunings[i] = remoteView(view)
		}
		return status, nil
	}
	id, err := sidecar.ParseId(params.Id)
	if err != nil || id == (sidecar.Id{}) {
		return nil, ErrUnknown
	}
	switch method {
	case MethodStart:
		_, estimate, err := tuner.Estimate(ctx, params.Model)
		if err != nil {
			return nil, err
		}
		limit, err := agreedLimit(estimate, params, 0, 0)
		if err != nil {
			return nil, err
		}
		view, err := tuner.start(ctx, id, params.Model, limit)
		if err != nil {
			return nil, err
		}
		return remoteView(view), nil
	case MethodGo:
		view, err := tuner.Show(id)
		if err != nil {
			return nil, err
		}
		if view.State != StatePaused || view.Left == nil {
			return nil, ErrState
		}
		// without a new limit the one they gave it holds
		limit := params.Limit
		agreed, err := agreedLimit(view.Left, params, view.SpentNanoUsd, view.Tries)
		if err != nil {
			return nil, err
		}
		if limit != nil {
			limit = &agreed
		}
		if view, err = tuner.Go(ctx, id, limit); err != nil {
			return nil, err
		}
		return remoteView(view), nil
	case MethodStop:
		view, err := tuner.Stop(ctx, id)
		if err != nil {
			return nil, err
		}
		return remoteView(view), nil
	case MethodRow:
		model, row, err := tuner.Row(id)
		if err != nil {
			return nil, err
		}
		if err := self.fits(target, ctx, model, row); err != nil {
			return nil, err
		}
		return &RowView{Model: model, Row: row}, nil
	}
	return nil, errParams
}

// The person's limit as this computer takes it: at most what was used and what it expects at most from there. ErrEstimate
// where that is more than they were shown elsewhere.
func agreedLimit(estimate *Estimate, params *Params, spentNanoUsd uint64, tries int) (Limit, error) {
	if params.Shown == nil {
		return Limit{}, ErrLimitNeeded
	}
	if params.Shown.NanoUsd < estimate.MostNanoUsd || estimate.MostNanoUsd == 0 && params.Shown.Runs < estimate.MostRuns {
		return Limit{}, ErrEstimate
	}
	if params.Limit == nil {
		return Limit{}, nil
	}
	limit := *params.Limit
	if 0 < limit.NanoUsd && !estimate.PriceUnknown {
		limit.NanoUsd = min(limit.NanoUsd, addCapped(spentNanoUsd, max(estimate.MostNanoUsd, estimate.Limit.NanoUsd)))
	}
	if 0 < limit.Runs {
		limit.Runs = min(limit.Runs, tries+max(estimate.MostRuns, estimate.Limit.Runs))
	}
	return limit, nil
}

// The price a person entered stays on the computer it was entered on. Amounts are what they tune by, and that a server
// of their own costs nothing is one.
func withoutPrice(subject *Subject) *Subject {
	if subject.Counting != CountEntered || !subject.Charged() {
		return subject
	}
	clone := *subject
	clone.Price = nil
	return &clone
}

func remoteView(view *View) *View {
	clone := *view
	clone.Subject = withoutPrice(view.Subject)
	return &clone
}
