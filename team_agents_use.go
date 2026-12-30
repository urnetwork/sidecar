//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A teammate's session while this person uses it: asked of its device over the management link that their grant opens.
// The answer to a task comes with the state, once the session's person sent it, and is kept here, so it's there when the
// other device is off and after the access ended.

// What this device was given of ref now, ErrTeamAgentGone for nothing.
func (self *Sidecar) teamAgentGiven(ctx context.Context, ref TeamAgentRef, level TeamAgentLevel) (*teamAgentsState, *aclAgentGrant, error) {
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return nil, nil, err
	}
	grant := state.given(ref)
	if grant == nil {
		return state, nil, ErrTeamAgentGone
	}
	if level == TeamAgentLevelPrompt && teamAgentLevelOf(grant.level) != TeamAgentLevelPrompt {
		return state, grant, ErrTeamAgentLevel
	}
	return state, grant, nil
}

// A teammate's session that this person was given, asked of its device now. One that doesn't answer is TeamAgentAway, and one
// whose access is over TeamAgentOver: neither is an error.
func (self *Sidecar) TeamAgentUse(ctx context.Context, ref TeamAgentRef) (*TeamAgentUse, error) {
	if directoryPersonCall(ctx) != nil {
		return nil, ErrTeamAgentPerson
	}
	keeper, err := self.teamAgents()
	if err != nil {
		return nil, err
	}
	state, grant, err := self.teamAgentGiven(ctx, ref, TeamAgentLevelLook)
	if state == nil {
		return nil, err
	}
	used, err := keeper.used(ref)
	if err != nil {
		return nil, err
	}
	use := &TeamAgentUse{TeamAgentRef: ref, Answer: used.Answer}
	if grant == nil {
		use.end()
		return use, nil
	}
	row, err := keeper.askState(ctx, ref)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if use.Work = TeamAgentAway; errors.Is(self.teamAgentUnasked(ctx, ref, err), ErrTeamAgentGone) {
			use.end()
		}
		return use, nil
	}
	use.Work = teamAgentWorkOf(row.Status)
	told := row.Guest
	if told == nil || teamAgentLevelOf(grant.level) != TeamAgentLevelPrompt {
		return use, nil
	}
	use.Held = told.Held
	use.CanSend = told.Ready && use.Work != TeamAgentAway
	use.CanStop = told.State == TeamAgentAnswerWorking && use.Work != TeamAgentAway
	if told.State != "" {
		use.Answer = &TeamAgentAnswer{State: told.State, Text: harnessShownText(told.Text)}
		if used.Answer == nil || *used.Answer != *use.Answer {
			if err := keeper.keep(ref, func(used *teamAgentUsed) bool {
				used.Answer = use.Answer
				return true
			}); err != nil {
				return nil, err
			}
		}
	}
	return use, nil
}

// The session of an access that is over: whatever wasn't sent by its end never is.
func (self *TeamAgentUse) end() {
	self.Work = TeamAgentOver
	if self.Answer == nil {
		return
	}
	switch self.Answer.State {
	case TeamAgentAnswerWorking:
		self.Answer = &TeamAgentAnswer{State: TeamAgentAnswerNone}
	case TeamAgentAnswerWaiting:
		self.Answer = &TeamAgentAnswer{State: TeamAgentAnswerNotSent}
	}
}

// Why ref's device gave no answer, err being what came of asking it: ErrTeamAgentGone where the access ended meanwhile, else
// err.
func (self *Sidecar) teamAgentUnasked(ctx context.Context, ref TeamAgentRef, err error) error {
	if state, _, given := self.teamAgentGiven(ctx, ref, TeamAgentLevelLook); state != nil && errors.Is(given, ErrTeamAgentGone) {
		return ErrTeamAgentGone
	}
	return err
}

// The session's row as its device answers it.
func (self *teamAgents) askState(ctx context.Context, ref TeamAgentRef) (*HarnessManageAgent, error) {
	ctx, cancel := context.WithTimeout(ctx, teamAgentAskTimeout)
	defer cancel()
	var row *HarnessManageAgent
	err := self.reading(ctx, ref.DeviceId, func(ctx context.Context, session *HarnessRemoteSession) error {
		var err error
		row, err = session.ManageAgent(ctx, ref.AgentId, HarnessRpcGetState, "")
		return err
	})
	if err == nil && row == nil {
		err = ErrHarnessRpcRefused
	}
	return row, err
}

// Gives a teammate's session a task, once for each TaskId. ErrTeamAgentTaskUnsure where it may have been taken, also for a
// second call with the same name.
func (self *Sidecar) SendTeamAgentTask(ctx context.Context, args *TeamAgentTaskArgs) error {
	if args == nil {
		return ErrTeamAgentGone
	}
	if err := teamAgentPerson(ctx, args.Confirmed); err != nil {
		return err
	}
	text := strings.TrimSpace(harnessShownText(args.Text))
	if args.TaskId == (Id{}) || text == "" || teamAgentTaskByteCount < len(text) {
		return fmt.Errorf("%w: a task has a name and up to %d bytes of text", ErrSidecarActionInvalid, teamAgentTaskByteCount)
	}
	state, _, err := self.teamAgentGiven(ctx, args.Ref, TeamAgentLevelPrompt)
	if err != nil {
		return err
	}
	keeper, err := self.teamAgents()
	if err != nil {
		return err
	}
	if used, err := keeper.used(args.Ref); err != nil {
		return err
	} else if task, given := used.Tasks[args.TaskId.String()]; given {
		return teamAgentTaskAgain(task)
	}
	row, err := keeper.askState(ctx, args.Ref)
	if err != nil {
		return self.teamAgentUnasked(ctx, args.Ref, err)
	}
	if row.Guest == nil || !row.Guest.Ready {
		return ErrTeamAgentBusy
	}
	// the task's name is kept before the text leaves, so that nothing sends it again whatever comes of it
	before, given, now := teamAgentTask{}, false, clockOrReal(self.clock).Now()
	if err := keeper.keep(args.Ref, func(used *teamAgentUsed) bool {
		if before, given = used.Tasks[args.TaskId.String()]; given {
			return false
		}
		for name, task := range used.Tasks {
			if time.UnixMilli(task.AtMillis).Add(teamAgentTaskKept).Before(now) {
				delete(used.Tasks, name)
			}
		}
		used.Tasks[args.TaskId.String()] = teamAgentTask{AtMillis: now.UnixMilli()}
		return true
	}); err != nil {
		return err
	}
	if given {
		return teamAgentTaskAgain(before)
	}
	address := AgentAddress{MemberId: state.config.memberIdOf(args.Ref.DeviceId), Name: AgentName(row.Guest.Name), RepoId: row.Guest.Inbox}
	if err := keeper.withLink(ctx, args.Ref.DeviceId, func(ctx context.Context, session *HarnessRemoteSession) error {
		return session.ManageAddressedAgent(ctx, args.Ref.AgentId, row.Guest.Run, address, HarnessRpcPrompt, text)
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrTeamAgentTaskUnsure, err)
	}
	return keeper.keep(args.Ref, func(used *teamAgentUsed) bool {
		used.Tasks[args.TaskId.String()] = teamAgentTask{AtMillis: now.UnixMilli(), Taken: true}
		used.Answer = &TeamAgentAnswer{State: TeamAgentAnswerWorking}
		return true
	})
}

// What a second call with one task's name is told: it is never sent twice.
func teamAgentTaskAgain(task teamAgentTask) error {
	if task.Taken {
		return nil
	}
	return ErrTeamAgentTaskUnsure
}

// Stops what a teammate's session does for this person. What its own person does there goes on.
func (self *Sidecar) StopTeamAgent(ctx context.Context, ref TeamAgentRef, confirmed bool) error {
	if err := teamAgentPerson(ctx, confirmed); err != nil {
		return err
	}
	if _, _, err := self.teamAgentGiven(ctx, ref, TeamAgentLevelPrompt); err != nil {
		return err
	}
	keeper, err := self.teamAgents()
	if err != nil {
		return err
	}
	row, err := keeper.askState(ctx, ref)
	if err != nil {
		return self.teamAgentUnasked(ctx, ref, err)
	}
	if row.Guest == nil || row.Guest.State != TeamAgentAnswerWorking {
		// nothing of theirs runs
		return nil
	}
	if err := keeper.withLink(ctx, ref.DeviceId, func(ctx context.Context, session *HarnessRemoteSession) error {
		_, err := session.ManageAgent(ctx, ref.AgentId, HarnessRpcAbort, "")
		return err
	}); err != nil {
		return self.teamAgentUnasked(ctx, ref, err)
	}
	return nil
}
