//go:build !ios_extension && !sidecar_http

// What an agent does for a guest, another member who was given it to prompt with a spending limit
// (harness_guest_budget.go). Whatever comes of a guest's text is held against that limit or refused, and where it can't
// be known whose work it is, it is refused. All of a run's tools pass guestRefusal, in harnessRunToolCall.
//
//	tools     only those of harnessGuestTools marked true, which keep the work and its cost in this agent. A shell, whose
//	          commands call ur and the gateway without saying for which agent, another agent, computer or enclave, mail,
//	          calendars, connected services, web pages and a raise of the budget are refused. So is a tool that isn't in
//	          the table: a test fails until somebody has decided it
//	helpers   a guest's work launches none, by whatever way: not by a plan whose step names one, and a step of the
//	          person's own that waits isn't started meanwhile
//	checks    no test of the repository runs for a guest in an enclave, since the guest can have had it written
//	out       nothing is written for a guest where others read it: not in a repository, a thread or a push. What they get
//	          is the agent's answer, once its person has read and sent it (harness_guest_answer.go). A web search reaches
//	          only the search company, and not where the run holds something private
//	models    one paid by use, held against the limit, or one on the person's own computers. One of a plan serves its
//	          person alone (R-PLAN-2)
//	private   what the person's mail, vault or marked sessions hold is not read for a guest (DESIGN-COMPUTE 7.10)
//	the end   once the grant has ended or was taken back, no tool and no model call starts; one under way may finish
//	outside   a command in the agents' container, and another harness there, can't be told apart by the agent that
//	          started it, so none opens or prompts an agent or calls a model there while one works for a guest

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Why something isn't done for a guest. The person and their agent read these, and each says which limit it was.
var (
	ErrHarnessGuestTool = errors.New("this work is for a teammate who may only prompt this agent, and that tool isn't part of it: " +
		"no shell, no web page, no mail, no calendar, no connected service and no other agent. Say so in your answer, so that the person here can do it themselves")
	ErrHarnessGuestOut = errors.New("this work is for a teammate, and nothing is written for them where others can read it: " +
		"put the result into your answer, which the person here reads first")
	ErrHarnessGuestPrivate = errors.New("this work is for a teammate, and what the person here keeps private isn't read or passed on for them: " +
		"the person can send it themselves")
	ErrHarnessGuestEnded = errors.New("the teammate this work is for has no access to this agent any more, so nothing new starts for them")
	ErrHarnessGuestModel = errors.New("this work is for a teammate, and this model runs on the person's own plan, which serves nobody else: " +
		"choose a model paid by use, or one on this device")
	// A caller outside the Harness that may come of a guest's text.
	ErrHarnessGuestCaller = errors.New("an agent works for a teammate here, so commands from the agents' container start nothing until it is done")
)

// Every tool, and whether it serves a guest. Never changes.
var harnessGuestTools = map[string]bool{
	// the agent's own files and repositories, and the web
	"read": true, "write": true, "edit": true, "ls": true, "find": true, "grep": true,
	"rg": true, HarnessToolGit: true, HarnessToolJj: true, WebSearchToolName: true,
	HarnessToolEvsRepos: true, HarnessToolEvsList: true, HarnessToolEvsHistory: true, HarnessToolEvsRead: true,
	HarnessToolSearch: true, HarnessToolRecordQuery: true, HarnessToolSkillRead: true, ListenersToolName: true,

	// its own run, and what it says of its work
	HarnessToolJobRead: true, HarnessToolJobWait: true, HarnessToolJobStop: true, HarnessToolResultRead: true,
	HarnessToolAskPerson: true, harnessToolContextEdit: true, harnessToolToolsLoad: true, "mentor_ask": true,
	HarnessToolThreadsList: true, HarnessToolMemoryNote: true,
	"harness_list": true, harnessToolRuns: true, inferModelsListToolName: true,
	HarnessToolComputeBalance: true, HarnessToolComputeSpend: true, "enclave_list": true,
	AgentToolRegister: true, AgentToolSummary: true, AgentToolList: true, AgentToolFind: true, AgentToolInbox: true,
	AgentToolWorkPlan: true, AgentToolWorkItems: true,
	HarnessToolSupportList: true, HarnessToolSupportRead: true,
	// ur is its own help here; a command it runs is judged as that command's tool
	harnessToolUr: true,

	WebFetchToolName: false, harnessToolBash: false, "ssh_exec": false,
	// the person's own skills are theirs
	HarnessToolSkillFind: false,
	HarnessToolUrBash:    false,
	"enclave_create":     false, "enclave_start": false, "enclave_stop": false, "enclave_delete": false,
	HarnessToolAgentLaunch: false, HarnessToolAgentPrompt: false, HarnessToolAgentWait: false, HarnessToolAgentStop: false,
	"harness_continue": false, AgentToolSend: false, AgentToolBroadcast: false,
	// the person's own connected harnesses: another maker's agent does the work there, on a plan that serves its person alone,
	// and no limit here counts what it spends
	"harness_run": false, "harness_run_wait": false, "harness_run_steer": false, "harness_run_stop": false, "harness_models": false,
	HarnessToolMailList: false, HarnessToolMailRead: false, "mail_send": false, HarnessToolSupportSend: false,
	CalendarToolList: false, CalendarToolAdd: false, CalendarToolUpdate: false, CalendarToolDelete: false,
	ServiceToolConnectionsList: false, ServiceToolConnectionRequest: false, ServiceToolCall: false,
	HarnessToolComputeBudgetRaise: false,
	// a program of the agent's own, whose reach no list here counts
	HarnessToolGoBuild: false, HarnessToolGoRun: false,
	// the folders of the person's phone
	HarnessToolFolderList: false, HarnessToolFolderRead: false, HarnessToolFolderWrite: false, HarnessToolFolderDelete: false,
	// asks the person for a repository of theirs
	HarnessToolRepoCreate: false,
}

// The tools that write where others can read it, refused for a guest with ErrHarnessGuestOut. git and jj do by a push.
var harnessGuestOutTools = map[string]bool{
	HarnessToolEvsWrite: true, HarnessToolEvsDelete: true, HarnessToolRecordAppend: true, HarnessToolThreadFile: true,
	HarnessToolReportProblem: true, AgentToolClose: true,
}

// Whom the call is for: whom its agent worked for as the call began, which a parked call keeps.
func (self *HarnessCall) forWork() *harnessWork {
	if self.work != nil {
		return self.work
	}
	return self.agent.currentWork()
}

// Why the call doesn't run, nil where it does.
func (self *HarnessCall) guestRefusal(tool string, args []byte) error {
	guests := self.forWork().guests
	switch {
	case len(guests) == 0:
		return nil
	case !self.agent.guestsStand(guests):
		return ErrHarnessGuestEnded
	case harnessGuestOut(tool, args):
		return fmt.Errorf("%w (%s)", ErrHarnessGuestOut, tool)
	case !harnessGuestTools[tool]:
		return fmt.Errorf("%w (%s)", ErrHarnessGuestTool, tool)
	case tool == AgentToolWorkPlan && harnessGuestPlanLaunches(args):
		return fmt.Errorf("%w (a step with an agent)", ErrHarnessGuestTool)
	case tool != WebSearchToolName:
		return nil
	}
	if marks, err := self.run.Marks(); err != nil || marks&HarnessMarkPrivate != 0 {
		return fmt.Errorf("%w (%s)", ErrHarnessGuestPrivate, tool)
	}
	return nil
}

// Whether a plan has a step that starts an agent. Arguments that don't read may.
func harnessGuestPlanLaunches(args []byte) bool {
	plan := struct {
		Steps []struct {
			Agent json.RawMessage `json:"agent"`
		} `json:"steps"`
	}{}
	if json.Unmarshal(args, &plan) != nil {
		return true
	}
	for _, step := range plan.Steps {
		if len(step.Agent) != 0 && string(step.Agent) != "null" {
			return true
		}
	}
	return false
}

// Whether the call writes where others can read it. A git command that doesn't read may.
func harnessGuestOut(tool string, args []byte) bool {
	if tool != HarnessToolGit && tool != HarnessToolJj {
		return harnessGuestOutTools[tool]
	}
	argv, err := gitToolArgv(args)
	if err != nil {
		return true
	}
	parsed, err := gitParseFront(tool == HarnessToolJj, argv)
	return err != nil || strings.HasSuffix(parsed.Command, "push")
}

// Marks the call's run before what gave the mark is returned. Nothing private is read for a guest.
func (self *HarnessCall) mark(ctx context.Context, marks HarnessMark) error {
	if marks&HarnessMarkPrivate != 0 && len(self.forWork().guests) != 0 {
		return ErrHarnessGuestPrivate
	}
	return self.run.Mark(ctx, marks)
}

// Whether each guest's grant stands now.
func (self *harnessAgent) guestsStand(guests []harnessGuest) bool {
	for _, guest := range guests {
		if self == nil || !self.harness.guestStands(guest) {
			return false
		}
	}
	return true
}

// Why the agent calls no such model now for whom it works, nil where it may: a guest's grant has ended, or the model is
// neither paid by use nor on the person's own computers.
func (self *harnessAgent) guestModelRefusal(selection *InferCatalogResolution) error {
	guests := self.currentWork().guests
	switch {
	case len(guests) == 0:
		return nil
	case !self.guestsStand(guests):
		self.holdGuests(TeamAgentHeldEnded)
		return ErrHarnessGuestEnded
	case selection == nil || selection.Entry == nil || !harnessRunBudgetBinds(selection.Entry) && selection.Entry.Kind != InferCatalogKindLocal:
		self.holdGuests(TeamAgentHeldModel)
		return ErrHarnessGuestModel
	}
	return nil
}

// A network that knows whether a guest's grant still stands: the Sidecar's.
type harnessGuestNetwork interface {
	GuestStands(guest harnessGuest) bool
}

var _ harnessGuestNetwork = (*harnessSidecarNetwork)(nil)

// Whether the grant's end is to come and nobody took it back. A Harness of no network was given none to take back.
func (self *Harness) guestStands(guest harnessGuest) bool {
	if !self.clock.Now().Before(time.UnixMilli(guest.EndsMs)) {
		return false
	}
	if self.network == nil {
		return true
	}
	network, ok := self.network.(harnessGuestNetwork)
	return ok && network.GuestStands(guest)
}

// See harnessGuestNetwork: the grant itself in the policy that stands now, with the terms the work began under.
func (self *harnessSidecarNetwork) GuestStands(guest harnessGuest) bool {
	identity, engine := self.sidecar.Identity(), self.engine()
	return identity != nil && engine != nil && engine.State().guestStands(guest, identity.SidecarId, self.sidecar.clock.Now())
}

// Whether the guest's own grant of their agent on device target stands at now, with the terms they began under.
func (self *AclState) guestStands(guest harnessGuest, target Id, now time.Time) bool {
	grantId, err := hex.DecodeString(guest.Rule)
	if err != nil || len(grantId) == 0 {
		return false
	}
	grant := self.requestedAgentGrant(AclSidecarSubject(guest.Device), AclSidecarSubject(target), guest.Agent, now, grantId)
	return grant != nil && grant.level == protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT &&
		grant.spendLimitNanoUsd == guest.LimitNanoUsd && grant.expiresMs == guest.EndsMs
}

// Whether the callers of these runs, or of none that is known, may open or prompt an agent or call a model here: not
// where one of the runs works for a guest, nor from the agents' container while any agent there does.
func (self *Harness) outsideRefusal(runIds ...Id) error {
	agents := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := []*harnessAgent{}
		for _, agent := range self.agents {
			agents = append(agents, agent)
		}
		return agents
	}()
	for _, agent := range agents {
		if len(agent.currentWork().guests) == 0 {
			continue
		}
		called := false
		for _, runId := range runIds {
			called = called || agent.run != nil && agent.run.Id() == runId
		}
		if called || self.container != nil && agent.Running() {
			return ErrHarnessGuestCaller
		}
	}
	return nil
}
