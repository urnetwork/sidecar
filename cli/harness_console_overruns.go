// A provider's overrun question in the console's Needs you pill (DESIGN-UI.md CN6, DESIGN-COMPUTE §44.5): what the
// provider charged and past which budget, as text, with Keep using and Stop using under the arrows and neither
// recommended. The daemon shows and answers it by the rules `ur compute providers` has, so the pill holds one only for a
// person who may answer, and it closes when anyone answers it anywhere.
package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	// What names a provider's question among the pill's subjects.
	urHarnessOverrunSubject = "overrun:"
	// The choices of the question and of what Stop using shows before it is confirmed.
	urHarnessOverrunKeep     = "keep"
	urHarnessOverrunStop     = "stop"
	urHarnessOverrunStopSure = "stop-confirm"
	urHarnessOverrunBack     = "back"
)

// The providers' open questions as the person's own terminal reads them, nil where this device answers none or the
// daemon does not say. An older daemon without the method shows none.
func (self *urHarnessView) overrunRead(ctx context.Context) *sidecar.ComputeOverrunsView {
	view := &sidecar.ComputeOverrunsView{}
	params := &sidecar.DaemonComputeChargesParams{Network: self.network}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodComputeOverruns, params, false, view); err != nil || !view.CanAnswer {
		return nil
	}
	return view
}

// The questions as they change: read again when the daemon raises compute_overrun, and within the settings' interval,
// which is how an answer given on another device closes one here.
func (self *urHarnessView) overrunFeed(ctx context.Context) <-chan *sidecar.ComputeOverrunsView {
	if !self.person || self.json || self.cli == nil {
		return nil
	}
	out := make(chan *sidecar.ComputeOverrunsView)
	go func() {
		defer close(out)
		settings := defaultUrHarnessConsoleSettings()
		// a place among the daemon's events before the first read, so an overrun between the two is not missed
		cursor := self.overrunAwait(ctx, "", 0)
		for ctx.Err() == nil {
			view := self.overrunRead(ctx)
			select {
			case out <- view:
			case <-ctx.Done():
				return
			}
			wait := settings.overrunRefresh
			if 0 < len(urHarnessOverrunsOpen(view)) {
				wait = settings.overrunOpenRefresh
			}
			cursor = self.overrunAwait(ctx, cursor, wait)
		}
	}()
	return out
}

// Waits for the daemon's next compute_overrun, at most wait, and answers the place to wait from next; empty for a
// daemon that has none, where the wait passes whole.
func (self *urHarnessView) overrunAwait(ctx context.Context, cursor string, wait time.Duration) string {
	deadline := time.Now().Add(wait)
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if cursor != "" && left <= 0 {
			return cursor
		}
		reply := &sidecar.DaemonEventsReply{}
		params := &sidecar.DaemonEventsParams{After: cursor, WaitMs: max(0, left.Milliseconds())}
		if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodEvents, params, false, reply); err != nil {
			timer := time.NewTimer(max(0, left))
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			return ""
		}
		first := cursor == ""
		cursor = reply.Cursor
		if first && wait <= 0 || reply.Gap {
			return cursor
		}
		for _, event := range reply.Events {
			if event.Kind == string(sidecar.SidecarEventComputeOverrun) {
				return cursor
			}
		}
	}
	return cursor
}

// view's open questions, in its order.
func urHarnessOverrunsOpen(view *sidecar.ComputeOverrunsView) []*sidecar.ComputeProviderStatus {
	open := []*sidecar.ComputeProviderStatus{}
	if view == nil || !view.CanAnswer {
		return open
	}
	for _, provider := range view.Providers {
		if provider.Open {
			open = append(open, provider)
		}
	}
	return open
}

// The question in one line, with the latest charge it is about.
func urHarnessOverrunText(view *sidecar.ComputeOverrunsView, provider *sidecar.ComputeProviderStatus) string {
	name := sidecar.InferProviderName(provider.Provider)
	question := " Keep using " + name + "?"
	if provider.State == "paused" {
		return name + " is paused for your network. It charged past a budget again before anyone answered." + question
	}
	for _, item := range view.Overruns {
		if item.ProviderSlug == provider.Provider {
			return name + " charged past a budget: " + sidecar.ComputeMoneyText(item.AmountNanoUsd) + ", " + item.DirectCharge().OverrunText() + "." + question
		}
	}
	return name + " charged past a budget." + question
}

// Takes a fresh read: a question answered elsewhere leaves the pill, and one the person is looking at closes.
func (self *urHarnessLiveScreen) overrunSnapshot(ctx context.Context, view *sidecar.ComputeOverrunsView) {
	_, before := self.overrunPending()
	self.overruns = view
	if _, after := self.overrunPending(); after != before {
		self.overrunStopping = false
	}
	self.refreshPills(ctx)
}

// The question the pill holds, nil for none, with what identifies it: a later revision is another question.
func (self *urHarnessLiveScreen) overrunPending() (*sidecar.ComputeProviderStatus, string) {
	open := urHarnessOverrunsOpen(self.overruns)
	if len(open) == 0 {
		return nil, ""
	}
	return open[0], fmt.Sprintf("%s%s:%d", urHarnessOverrunSubject, open[0].Provider, open[0].Revision)
}

// The question's rows. Stop using shows what moves and what stops before the row that signs it.
func (self *urHarnessLiveScreen) overrunRows(pill urHarnessConsoleChoiceId, provider *sidecar.ComputeProviderStatus) []urHarnessConsoleChoice {
	name := sidecar.InferProviderName(provider.Provider)
	if !self.overrunStopping {
		self.title = urHarnessOverrunText(self.overruns, provider)
		return []urHarnessConsoleChoice{
			urHarnessLiveChoice(pill.subject, urHarnessOverrunKeep, "Keep using"),
			urHarnessLiveChoice(pill.subject, urHarnessOverrunStop, "Stop using"),
		}
	}
	self.title = "Stop using " + name + " for direct calls on this network?"
	rows := []urHarnessConsoleChoice{urHarnessLiveChoice(pill.subject, urHarnessOverrunBack, "Back")}
	for i, move := range provider.StopPreview.Moves {
		text := move.Model + " stops"
		if move.Destination != nil {
			text = move.Model + " moves to " + *move.Destination
		}
		row := urHarnessLiveChoice(pill.subject, fmt.Sprintf("move-%d", i), text)
		row.disabled = true
		rows = append(rows, row)
	}
	return append(rows, urHarnessLiveChoice(pill.subject, urHarnessOverrunStopSure, "Stop using "+name))
}

// The person's answer, at the revision they read. The daemon refuses one the network has moved past.
func (self *urHarnessLiveScreen) overrunChoose(ctx context.Context, pill urHarnessConsoleChoiceId, choice string) error {
	provider, subject := self.overrunPending()
	if provider == nil || subject != pill.subject || !self.view.person || self.view.json {
		return sidecar.ErrComputeProviderChoice
	}
	decision := sidecar.ComputeProviderDecision{Provider: provider.Provider, Revision: provider.Revision}
	switch choice {
	case urHarnessOverrunKeep:
		decision.Answer = urHarnessOverrunKeep
	case urHarnessOverrunStop:
		if !provider.StopPreview.Complete(provider.Provider) {
			return errors.New("refresh model providers to see what will move or stop before confirming")
		}
		self.overrunStopping = true
		self.open(ctx, pill)
		return nil
	case urHarnessOverrunBack:
		self.overrunStopping = false
		self.open(ctx, pill)
		return nil
	case urHarnessOverrunStopSure:
		if !self.overrunStopping || !provider.StopPreview.Complete(provider.Provider) {
			return sidecar.ErrComputeProviderChoice
		}
		decision.Answer = urHarnessOverrunStop
		decision.PolicyRevision = provider.StopPreview.PolicyRevision
	default:
		return sidecar.ErrComputeProviderChoice
	}
	self.overrunStopping = false
	params := &sidecar.DaemonComputeOverrunParams{Network: self.view.network, ComputeProviderDecision: decision}
	if err := self.view.cli.callDaemon(ctx, sidecar.DaemonMethodComputeAnswerOverrun, params, true, &struct{}{}); err != nil {
		return err
	}
	self.overrunSnapshot(ctx, self.view.overrunRead(ctx))
	return nil
}
