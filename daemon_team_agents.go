//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The team's sessions over the daemon, for a remote-mode app and ur (team_agents_wire.go has the names and params): each
// method is team_agents.go's of the same name.
//
// All of it is for a person alone (owner decision 1490). The acts are Confirm methods, and every method, a read too, is
// refused in any mode but control and under an agent of a network that the daemon hosts: what a teammate asked, what their
// session answered and who may use one are not for an agent. A read taints the runs above its caller besides, since names,
// tasks and answers are other people's text.
//
// A teammate's session that this person was allowed is asked whether it works, given a task and stopped with no unlock of
// this computer (owner decision 1734): the four methods that do so hand teamAgentWay down, after the check of the person,
// since a daemon has no member replica whose scope would open the link. It is written into this computer's record.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// Params that name nothing this method acts on.
var errDaemonTeamAgentParams = errors.New("name what of the team's sessions this is about")

// The methods, each on its call's network's Sidecar. hosted lists the daemon's networks.
func DaemonTeamAgentsMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	return daemonTeamAgentsMethods(hosted, harnessDaemonLinkRecord)
}

// DaemonTeamAgentsMethods, with each Sidecar's links to teammates' devices recorded where linkRecord says.
func daemonTeamAgentsMethods(hosted func() []DaemonNetwork, linkRecord func(sidecar *Sidecar) (RecordWriter, error)) []*DaemonMethod {
	// for a method whose person is checked, and that asks a teammate's device
	using := func(ctx context.Context, sidecar *Sidecar) context.Context {
		return withTeamAgentWay(ctx, &teamAgentWay{
			capture:   sidecar.captureDaemonMemberTeamScope,
			whileOpen: func(ctx context.Context) (context.Context, context.CancelFunc) { return harnessWhileOpen(ctx, sidecar) },
			record: func(session *HarnessRemoteSession) error {
				return recordHarnessLink(sidecar, func() (RecordWriter, error) { return linkRecord(sidecar) }, session)
			},
		})
	}
	person := func(ctx context.Context, call *DaemonCall) error {
		if call.Hello == nil || call.Hello.Mode != DaemonModeControl || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
			return ErrTeamAgentPerson
		}
		return nil
	}
	read := func(name string, answer func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentParams) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := person(ctx, call); err != nil {
				return nil, err
			}
			params, err := decodeDaemonTeamAgentParams[DaemonTeamAgentParams](call)
			if err != nil {
				return nil, err
			}
			if err := call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid)); err != nil {
				return nil, fmt.Errorf("the caller's runs were not tainted, so no untrusted text is returned: %w", err)
			}
			return answer(ctx, call.Sidecar, params)
		}}
	}
	return []*DaemonMethod{
		read(DaemonMethodTeamAgents, func(ctx context.Context, sidecar *Sidecar, _ *DaemonTeamAgentParams) (any, error) {
			return sidecar.TeamAgents(using(ctx, sidecar))
		}),
		read(DaemonMethodTeamAgentPage, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentParams) (any, error) {
			if params.Name == "" {
				return nil, errDaemonTeamAgentParams
			}
			return sidecar.TeamAgentPage(ctx, params.Name)
		}),
		read(DaemonMethodTeamAgentAnswers, func(ctx context.Context, sidecar *Sidecar, _ *DaemonTeamAgentParams) (any, error) {
			answers, err := sidecar.TeamAgentAnswers(ctx)
			if err != nil {
				return nil, err
			}
			return &DaemonTeamAgentAnswersReply{Answers: append([]*TeamAgentWaitingAnswer{}, answers...)}, nil
		}),
		read(DaemonMethodTeamAgentUse, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentParams) (any, error) {
			if params.Ref == nil {
				return nil, errDaemonTeamAgentParams
			}
			return sidecar.TeamAgentUse(using(ctx, sidecar), *params.Ref)
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentAsk, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentAskParams) (any, error) {
			requestId, err := sidecar.AskTeamAgent(ctx, &TeamAgentAskArgs{
				Ref: params.Ref, Level: params.Level, LimitNanoUsd: params.LimitNanoUsd, UntilMillis: params.UntilMillis,
				NotAfterMillis: params.NotAfterMillis, Reason: params.Reason, Confirmed: true,
			})
			if err != nil {
				return nil, err
			}
			return &DaemonTeamAgentAskReply{RequestId: requestId}, nil
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentCancel, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentParams) (any, error) {
			if params.RequestId == nil {
				return nil, errDaemonTeamAgentParams
			}
			return nil, sidecar.CancelTeamAgentRequest(ctx, *params.RequestId, true)
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentShow, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentShowParams) (any, error) {
			return nil, sidecar.ShowTeamAgent(ctx, &TeamAgentShowArgs{AgentId: params.AgentId, Shown: params.Shown, Confirmed: true})
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentEnd, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentEndParams) (any, error) {
			return nil, sidecar.EndTeamAgentAccess(ctx, &TeamAgentEndArgs{GrantKey: params.GrantKey, Confirmed: true})
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentTask, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentTaskParams) (any, error) {
			return nil, sidecar.SendTeamAgentTask(using(ctx, sidecar), &TeamAgentTaskArgs{Ref: params.Ref, TaskId: params.TaskId, Text: params.Text, Confirmed: true})
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentStop, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentParams) (any, error) {
			if params.Ref == nil {
				return nil, errDaemonTeamAgentParams
			}
			return nil, sidecar.StopTeamAgent(using(ctx, sidecar), *params.Ref, true)
		}),
		daemonTeamAgentAct(DaemonMethodTeamAgentAnswer, person, func(ctx context.Context, sidecar *Sidecar, params *DaemonTeamAgentAnswerParams) (any, error) {
			return nil, sidecar.DecideTeamAgentAnswer(ctx, &TeamAgentAnswerArgs{AnswerId: params.AnswerId, Send: params.Send, Digest: params.Digest, Confirmed: true})
		}),
	}
}

// One of the person's acts: a Confirm method, whose handler refuses an unconfirmed call too.
func daemonTeamAgentAct[P any](name string, person func(ctx context.Context, call *DaemonCall) error, act func(ctx context.Context, sidecar *Sidecar, params *P) (any, error)) *DaemonMethod {
	return &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		if !call.Confirmed {
			return nil, ErrTeamAgentPerson
		}
		if err := person(ctx, call); err != nil {
			return nil, err
		}
		params, err := decodeDaemonTeamAgentParams[P](call)
		if err != nil {
			return nil, err
		}
		reply, err := act(ctx, call.Sidecar, params)
		if err != nil {
			return nil, err
		}
		if reply == nil {
			reply = struct{}{}
		}
		return reply, nil
	}}
}

// The call's params, with nothing in them that the method doesn't read.
func decodeDaemonTeamAgentParams[P any](call *DaemonCall) (*P, error) {
	params := new(P)
	if err := decodeDaemonTeamAccessParams(call, params); err != nil {
		return nil, errDaemonTeamAgentParams
	}
	return params, nil
}
