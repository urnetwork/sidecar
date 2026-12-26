//go:build !ios_extension && !sidecar_http

package tuning

// answer.go -- what a tuner answers of the methods (wire.go), whoever asks: a Service beside it, or the page's program of
// ur.io (program_serve.go). None of it reads or changes anything of the person's but their tunings.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
)

// Keeps that a result is on its way, for a Service that sent it.
const methodSent = "tune.sent"

var errParams = errors.New("invalid tuning request")

// Answers one method. A caller that is gone once done closes waits for no change any more. nil for one that stays.
func (self *Tuner) answer(ctx context.Context, method string, params *Params, done <-chan struct{}) (any, error) {
	switch method {
	case MethodEstimate:
		subject, estimate, err := self.Estimate(ctx, params.Model)
		if err != nil {
			return nil, err
		}
		return &EstimateView{Subject: subject, Estimate: estimate}, nil
	case MethodStart:
		if params.Limit == nil {
			return nil, ErrLimitNeeded
		}
		return self.Start(ctx, params.Model, *params.Limit)
	case MethodStatus:
		return self.status(ctx, params, done)
	}
	id, err := sidecar.ParseId(params.Id)
	if err != nil {
		return nil, ErrUnknown
	}
	switch method {
	case MethodStop:
		return self.Stop(ctx, id)
	case MethodGo:
		return self.Go(ctx, id, params.Limit)
	case MethodRow:
		model, row, err := self.Row(id)
		if err != nil {
			return nil, err
		}
		return &RowView{Model: model, Row: row}, nil
	case MethodFile:
		return self.fileView(ctx, id, params.WithName)
	case methodSent:
		return nil, self.Sent(id)
	case MethodForget:
		return nil, self.Forget(id)
	}
	return nil, errParams
}

// The tunings, or one, at once or after a change.
func (self *Tuner) status(ctx context.Context, params *Params, done <-chan struct{}) (*StatusView, error) {
	revision, changed := self.Changes()
	if params.After != nil && *params.After == revision && 0 < self.args.WatchWait {
		timer := time.NewTimer(self.args.WatchWait)
		defer timer.Stop()
		select {
		case <-changed:
		case <-timer.C:
		case <-done:
		case <-ctx.Done():
		}
		revision, _ = self.Changes()
	}
	view := &StatusView{Revision: revision, Tunings: []*View{}, Summaries: map[string]string{}}
	if params.Id == "" {
		tunings, err := self.List()
		if err != nil {
			return nil, err
		}
		view.Tunings = tunings
	} else {
		id, err := sidecar.ParseId(params.Id)
		if err != nil {
			return nil, ErrUnknown
		}
		shown, err := self.Show(id)
		if err != nil {
			return nil, err
		}
		view.Tunings = append(view.Tunings, shown)
	}
	for _, shown := range view.Tunings {
		if shown.Result != nil {
			view.Summaries[shown.Id.String()] = Summary(shown.Subject, shown.Result)
		}
	}
	return view, nil
}

// A tuning's file as it is shown.
func (self *Tuner) fileView(ctx context.Context, id sidecar.Id, withName bool) (*FileView, error) {
	file, err := self.File(ctx, id, withName)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(file.Data)
	return &FileView{Name: file.Name, Text: string(file.Data), Sha256: hex.EncodeToString(digest[:]), Summary: file.Claim.Summary(), OwnName: file.OwnName}, nil
}
