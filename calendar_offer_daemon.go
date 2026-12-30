//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the events that agents proposed (calendar_offer.go), for `ur calendar proposed` and an app
// that stands on this daemon, on the call's network's Sidecar:
//
//	calendar.proposed          a session's proposed events, each with its file and the person's answer. It is text of a
//	                           session, so the runs above the caller are tainted first (cli/cmd_calendar_proposed.go)
//	calendar.proposed.answers  the person's answers by the events' UIDs, without a word of an event
//	calendar.proposed.answer   a Confirm method: the person's answer to one, or that they take it back

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

const (
	DaemonMethodCalendarProposed        = "calendar.proposed"
	DaemonMethodCalendarProposedAnswers = "calendar.proposed.answers"
	DaemonMethodCalendarProposedAnswer  = "calendar.proposed.answer"
)

// Which network's proposed events are asked for, and of which session, or all.
type DaemonCalendarProposedParams struct {
	Network string `json:"network,omitempty"`
	Run     string `json:"run,omitempty"`
}

// The person's answer to one proposed event.
type DaemonCalendarProposedAnswerParams struct {
	Network string `json:"network,omitempty"`
	Uid     string `json:"uid"`
	// a CalendarOffer* answer, "" to take the one before back
	State string `json:"state,omitempty"`
}

// One proposed event.
type DaemonCalendarProposed struct {
	Uid   string            `json:"uid"`
	State string            `json:"state,omitempty"`
	Event *CalendarProposal `json:"event"`
	Ics   []byte            `json:"ics"`
}

// The proposed events that the daemon answers with.
type DaemonCalendarProposedReply struct {
	Events []*DaemonCalendarProposed `json:"events"`
}

// The person's answers to proposed events, by the event's UID.
type DaemonCalendarProposedAnswersReply struct {
	Answers map[string]*CalendarOfferAnswer `json:"answers"`
}

// The three methods. taint marks the runs above a caller before it reads a session, and refuses where it can't tell.
func DaemonCalendarProposedMethods(taint func(ctx context.Context, call *DaemonCall) error) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodCalendarProposed,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarProposedParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				runId, err := ParseId(params.Run)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
				}
				if err := taint(ctx, call); err != nil {
					return nil, err
				}
				offers, err := call.Sidecar.CalendarRunOffers(ctx, runId)
				if err != nil {
					return nil, err
				}
				reply := &DaemonCalendarProposedReply{Events: []*DaemonCalendarProposed{}}
				for _, offer := range offers {
					content, err := offer.Ics(clockOrReal(call.Sidecar.clock).Now())
					if err != nil {
						continue
					}
					reply.Events = append(reply.Events, &DaemonCalendarProposed{Uid: offer.Uid, State: offer.State, Event: offer.Proposal(), Ics: content})
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodCalendarProposedAnswers,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonSocketParams(call, &DaemonCalendarProposedParams{}); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
				}
				uidAnswers, err := call.Sidecar.CalendarOfferAnswers().All(ctx)
				if err != nil {
					return nil, err
				}
				return &DaemonCalendarProposedAnswersReply{Answers: uidAnswers}, nil
			},
		},
		{
			Name:    DaemonMethodCalendarProposedAnswer,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarProposedAnswerParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
				}
				if !call.Confirmed {
					return nil, errDaemonCalendarOfferUnconfirmed
				}
				if err := call.Sidecar.CalendarOfferAnswers().Answer(ctx, params.Uid, params.State); err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
	}
}

var errDaemonCalendarOfferUnconfirmed = errors.New("calendar: only the person answers a proposed event")
