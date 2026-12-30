//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// One session of this device's Harness on the daemon's harness-rpc link (DESIGN-COMPUTE §7.10, §15.1's
// `ur harness rpc [--session <id> | --new]`): Pi's RPC for the person at this device's terminal.
//
//	--session <id>   the open session of that run id, as list_sessions and the management listing name it
//	--new, or none   a session opened for this link; it is closed with the link if nothing was ever asked of it, and
//	                 otherwise stays open, so --session reaches it again
//
// Only the person's own lines are served: typed at the terminal, with no harness process among ur's ancestors. Lines
// piped to stdin are an unknown run's and the session is refused, as the management mode refuses them. What a session
// shows is what the same link shows from another device: the recorded text of its messages with secrets and personal data
// taken out, and events without approvals, payments, input dialogs or attestations. Those stay in ur's own views and on
// the person's approval-capable devices, so no line here can answer one.
//
//	prompt {message, streamingBehavior?}, steer {message}, follow_up {message}, abort   the session's agent
//	get_state, get_messages, get_tree, list_sessions
//	set_model {provider, modelId}, compact {customInstructions?}
//	switch_session {sessionPath}   the link's later commands reach another open session, named by its id
//	fork {entryId}, clone          a new session from this one's recorded run, which the link then moves to
//	subscribe {from_seq?}, ui_response
//
// The grammar's file commands, ur_file_card, ur_file_read and ur_file_save, are an attached device's view of the workspace.
// They are refused here, as is any command the session cannot carry out: answered failed with the reason, and the session
// goes on.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What a session reads of this device's recorded runs, and how it branches from one.
type harnessRpcDaemonRuns interface {
	// The recorded text of agent's open run, the answer to command.
	Messages(ctx context.Context, agent *harnessAgent, command *HarnessRpcCommand) (*HarnessRpcResponse, error)
	// The nodes of a run, without their text.
	Tree(ctx context.Context, runId Id) ([]*SessionTreeNode, error)
	// Starts a new session from a recorded run.
	Branch(ctx context.Context, spec *SessionContinueSpec) (*SessionContinued, error)
}

var (
	// The lines are not the person's own.
	errHarnessRpcSessionPerson = errors.New("a session takes only what its person types at this device's terminal")
	// No open session has the id.
	errHarnessRpcSessionNone = errors.New("no open session here has that id")
	// The session the link reaches was closed.
	errHarnessRpcSessionEnded = errors.New("this session has ended; switch_session reaches another")
	// This daemon reads no recorded runs for the session's network.
	errHarnessRpcSessionRuns = errors.New("this device's recorded runs cannot be read now")
	// A file of the session's workspace, which this link never opens.
	errHarnessRpcSessionFiles = errors.New("this link opens no files; `ur open` does")
	// An answer past the link's line bound.
	errHarnessRpcSessionLong = errors.New("the answer is too long for one line of this link")
)

// list_sessions' answer.
type harnessRpcSessionList struct {
	Sessions []HarnessManageAgent `json:"sessions"`
}

// get_tree's answer.
type harnessRpcSessionTree struct {
	Tree []*SessionTreeNode `json:"tree"`
}

// The answer of a command whose text an agent took, as Pi writes it.
type harnessRpcSessionTaken struct {
	Disposition string `json:"disposition"`
}

// switch_session's, fork's and clone's answer: the session the link reaches now.
type harnessRpcSessionMoved struct {
	Cancelled bool `json:"cancelled"`
	Session   Id   `json:"session"`
	Agent     Id   `json:"agent"`
}

// One link's session.
type harnessRpcDaemonSession struct {
	target   *harnessRpcDaemonTarget
	endpoint *HarnessRemoteSession
	// The session the commands reach and its events. Only the loop that reads the commands changes them.
	agent  *harnessAgent
	sender *harnessWatchSender
}

// Whether link is this device's own session of the person at its terminal, whose origin the daemon read. No link from
// another device is one.
func harnessRpcDaemonPersonLink(link HarnessAttachLink) bool {
	local, ok := link.(*harnessRpcDaemonLink)
	return ok && local != nil && local.header != nil && local.header.Mode == HarnessAttachModeCarried &&
		harnessOriginCheck(local.header.Origin) == nil && local.header.Origin.Kind == HarnessOriginPerson
}

// The agent a hello's session names, or one opened for the link where it names none; opened says which.
func (self *harnessRpcDaemonTarget) session(ctx context.Context, sessionText string) (agent *harnessAgent, opened bool, err error) {
	if sessionText != "" {
		agent, err = self.openSession(sessionText)
		return agent, false, err
	}
	if self.open == nil {
		return nil, false, errHarnessRpcSessionRuns
	}
	agent, err = self.open(ctx)
	return agent, err == nil, err
}

// The open session a person named by its id.
func (self *harnessRpcDaemonTarget) openSession(sessionText string) (*harnessAgent, error) {
	sessionId, err := ParseId(sessionText)
	if err != nil {
		return nil, errHarnessRpcSessionNone
	}
	agent, err := self.harness.remoteSessionAgent(sessionId)
	if err != nil {
		return nil, errHarnessRpcSessionNone
	}
	return agent, nil
}

// Serves the session a hello names on link until the link ends.
func (self *harnessRpcDaemonTarget) serveSession(ctx context.Context, link *harnessRpcDaemonLink, agent *harnessAgent) error {
	endpoint, err := newHarnessRemoteEndpoint(ctx, &HarnessRemoteSessionArgs{
		Link:     link,
		Settings: self.harness.Settings(),
		Authorize: func(ctx context.Context, admitted HarnessAttachLink, peer Id) error {
			if admitted != HarnessAttachLink(link) || peer != self.sidecarId || !harnessRpcDaemonPersonLink(admitted) || !self.current() {
				return ErrHarnessRpcRefused
			}
			return ctx.Err()
		},
	}, HarnessRpcReceiver, HarnessRpcModeSession)
	if err != nil {
		return err
	}
	defer endpoint.Close()
	session := &harnessRpcDaemonSession{target: self, endpoint: endpoint}
	session.reach(agent)
	defer func() { session.sender.close() }()
	return session.serve(ctx)
}

// Moves the link to agent's session. The events of the one before stop first, so none of them follows the answer.
func (self *harnessRpcDaemonSession) reach(agent *harnessAgent) {
	if self.sender != nil {
		self.sender.leave()
	}
	self.agent = agent
	// its events are kept from now on, so subscribe can begin at any the link had
	self.target.harness.OpenView(agent.Id())
	self.sender = &harnessWatchSender{
		codec: self.endpoint.codec, harness: self.target.harness, selected: agent.Id(), authorize: self.endpoint.allowed,
		local: harnessRpcDaemonPersonLink,
	}
}

// Reads and answers the link's commands in the order they came. A compaction alone answers when it is done, so an abort
// sent after it still reaches it.
func (self *harnessRpcDaemonSession) serve(ctx context.Context) error {
	codec := self.endpoint.codec
	for {
		command, err := codec.ReadCommand()
		var refusal *HarnessRpcRefusal
		if errors.As(err, &refusal) {
			continue
		}
		if errors.Is(err, ErrHarnessRpcClosed) {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if !self.endpoint.allowed(ctx) {
			return ErrHarnessRpcRefused
		}
		switch command.Type {
		case HarnessRpcSubscribe, HarnessRpcUiResponse:
			if self.agent.isClosed() {
				err = self.answer(command, nil, errHarnessRpcSessionEnded)
			} else if command.Type == HarnessRpcSubscribe {
				err = self.sender.subscribe(ctx, command)
			} else {
				err = self.sender.answer(ctx, command)
			}
		case HarnessRpcCompact:
			agent := self.agent
			go func() {
				self.answer(command, nil, harnessRpcSessionCompact(ctx, agent, command))
			}()
		case HarnessRpcGetMessages:
			err = self.messages(ctx, command)
		default:
			data, failed := self.command(ctx, command)
			err = self.answer(command, data, failed)
		}
		if err != nil {
			return err
		}
	}
}

// Answers command with data, or failed with why. An answer too long for one line is a failed one.
func (self *harnessRpcDaemonSession) answer(command *HarnessRpcCommand, data any, failed error) error {
	codec := self.endpoint.codec
	fail := func(why error) error {
		return codec.WriteResponse(NewHarnessRpcFailure(command.Id, command.Type, HarnessSanitizeLine(why.Error())))
	}
	if failed != nil {
		return fail(failed)
	}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, data)
	if err != nil {
		return fail(err)
	}
	err = codec.WriteResponse(response)
	if errors.Is(err, ErrHarnessRpcLineTooLong) {
		return fail(errHarnessRpcSessionLong)
	}
	return err
}

// Refuses a command that has a member the session does not take, so nothing asked for is silently left out.
func harnessRpcSessionTakes(command *HarnessRpcCommand, names ...string) error {
	for _, field := range command.fields {
		if !slices.Contains(names, field.name) {
			return fmt.Errorf("%s does not take %q here", command.Type, field.name)
		}
	}
	return nil
}

// The text of a command's message.
func harnessRpcSessionMessage(command *HarnessRpcCommand) (string, error) {
	message := ""
	if !command.Decode("message", &message) || strings.TrimSpace(message) == "" {
		return "", fmt.Errorf("%s needs its message", command.Type)
	}
	return message, nil
}

// Carries out one command on the session's agent, or moves the link.
func (self *harnessRpcDaemonSession) command(ctx context.Context, command *HarnessRpcCommand) (any, error) {
	switch command.Type {
	case HarnessRpcListSessions:
		if err := harnessRpcSessionTakes(command); err != nil {
			return nil, err
		}
		rows, err := self.target.harness.manageListAgents()
		if err != nil {
			return nil, err
		}
		return &harnessRpcSessionList{Sessions: rows.Agents}, nil
	case HarnessRpcSwitchSession:
		if err := harnessRpcSessionTakes(command, "sessionPath"); err != nil {
			return nil, err
		}
		sessionText := ""
		command.Decode("sessionPath", &sessionText)
		agent, err := self.target.openSession(sessionText)
		if err != nil {
			return nil, err
		}
		return self.moved(agent), nil
	}
	if self.agent.isClosed() {
		return nil, errHarnessRpcSessionEnded
	}
	switch command.Type {
	case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
		return self.say(ctx, command)
	case HarnessRpcAbort:
		if err := harnessRpcSessionTakes(command); err != nil {
			return nil, err
		}
		self.agent.Abort()
		return nil, nil
	case HarnessRpcGetState:
		if err := harnessRpcSessionTakes(command); err != nil {
			return nil, err
		}
		return self.state()
	case HarnessRpcSetModel:
		return nil, self.setModel(command)
	case HarnessRpcGetTree:
		if err := harnessRpcSessionTakes(command); err != nil {
			return nil, err
		}
		if self.target.runs == nil {
			return nil, errHarnessRpcSessionRuns
		}
		tree, err := self.target.runs.Tree(ctx, self.agent.Run().Id())
		if err != nil {
			return nil, err
		}
		return &harnessRpcSessionTree{Tree: tree}, nil
	case HarnessRpcFork, HarnessRpcClone:
		return self.branch(ctx, command)
	case HarnessRpcFileCard, HarnessRpcFileRead, HarnessRpcFileSave:
		return nil, errHarnessRpcSessionFiles
	}
	return nil, fmt.Errorf("Unknown command: %s", command.Type)
}

// Hands the session's agent the person's text: a prompt starts a run, and while one goes on a prompt that says how is
// queued as that; steer and follow_up are always queued.
func (self *harnessRpcDaemonSession) say(ctx context.Context, command *HarnessRpcCommand) (any, error) {
	takes := []string{"message"}
	if command.Type == HarnessRpcPrompt {
		takes = append(takes, "streamingBehavior")
	}
	if err := harnessRpcSessionTakes(command, takes...); err != nil {
		return nil, err
	}
	message, err := harnessRpcSessionMessage(command)
	if err != nil {
		return nil, err
	}
	how := command.Type
	if command.Field("streamingBehavior") != nil {
		behavior := ""
		command.Decode("streamingBehavior", &behavior)
		if behavior != "steer" && behavior != "followUp" {
			return nil, errors.New("streamingBehavior is steer or followUp")
		}
		if self.agent.Running() {
			if how = HarnessRpcSteer; behavior == "followUp" {
				how = HarnessRpcFollowUp
			}
		}
	}
	taken := &harnessRpcSessionTaken{Disposition: HarnessPromptQueued}
	switch how {
	case HarnessRpcPrompt:
		taken.Disposition = HarnessPromptStarted
		err = self.agent.PromptAs(ctx, HarnessPersonOrigin(), message, nil)
	case HarnessRpcSteer:
		err = self.agent.SteerAs(ctx, HarnessPersonOrigin(), message)
	default:
		err = self.agent.FollowUpAs(ctx, HarnessPersonOrigin(), message)
	}
	if err != nil {
		return nil, err
	}
	return taken, nil
}

// The session's own row of the listing.
func (self *harnessRpcDaemonSession) state() (any, error) {
	rows, err := self.target.harness.manageListAgents()
	if err != nil {
		return nil, err
	}
	for _, row := range rows.Agents {
		if row.Id == self.agent.Id() {
			return row, nil
		}
	}
	return nil, errHarnessRpcSessionEnded
}

// Takes the model Pi's two members name at the next call: a catalog name starts with its provider, so modelId may be
// the whole name or what follows the provider.
func (self *harnessRpcDaemonSession) setModel(command *HarnessRpcCommand) error {
	if err := harnessRpcSessionTakes(command, "provider", "modelId"); err != nil {
		return err
	}
	provider, model := "", ""
	command.Decode("provider", &provider)
	command.Decode("modelId", &model)
	if provider == "" || model == "" {
		return errors.New("set_model needs its provider and modelId")
	}
	if !strings.HasPrefix(model, provider+"-") {
		model = provider + "-" + model
	}
	return self.agent.SetModel(model)
}

// Compacts agent's context now, refused while it runs.
func harnessRpcSessionCompact(ctx context.Context, agent *harnessAgent, command *HarnessRpcCommand) error {
	if err := harnessRpcSessionTakes(command, "customInstructions"); err != nil {
		return err
	}
	if agent.isClosed() {
		return errHarnessRpcSessionEnded
	}
	instructions := ""
	if command.Field("customInstructions") != nil && !command.Decode("customInstructions", &instructions) {
		return errors.New("compact's customInstructions is a text")
	}
	return agent.Compact(ctx, instructions)
}

// Answers get_messages with the session's recorded text.
func (self *harnessRpcDaemonSession) messages(ctx context.Context, command *HarnessRpcCommand) error {
	if err := harnessRpcSessionTakes(command); err != nil {
		return self.answer(command, nil, err)
	}
	if self.agent.isClosed() {
		return self.answer(command, nil, errHarnessRpcSessionEnded)
	}
	if self.target.runs == nil {
		return self.answer(command, nil, errHarnessRpcSessionRuns)
	}
	response, err := self.target.runs.Messages(ctx, self.agent, command)
	if err != nil || response == nil {
		// the reader says only that the text could not be verified, or changed while it was read
		return self.answer(command, nil, errHarnessRpcSessionRuns)
	}
	return self.endpoint.codec.WriteResponse(response)
}

// Starts a new session from this one's recorded run, at an entry or whole, and moves the link to it.
func (self *harnessRpcDaemonSession) branch(ctx context.Context, command *HarnessRpcCommand) (any, error) {
	spec := &SessionContinueSpec{RunId: self.agent.Run().Id(), Act: SessionContinueActClone}
	takes := []string{}
	if command.Type == HarnessRpcFork {
		spec.Act = SessionContinueActFork
		takes = append(takes, "entryId")
	}
	if err := harnessRpcSessionTakes(command, takes...); err != nil {
		return nil, err
	}
	if command.Type == HarnessRpcFork && (!command.Decode("entryId", &spec.At) || spec.At == "") {
		return nil, errors.New("fork needs its entryId, a node of get_tree")
	}
	if self.target.runs == nil {
		return nil, errHarnessRpcSessionRuns
	}
	started, err := self.target.runs.Branch(ctx, spec)
	if err != nil {
		return nil, err
	}
	agent, ok := self.target.harness.agentOf(started.AgentId)
	if !ok || agent.isClosed() || agent.Run() == nil || agent.Run().Id() != started.NewRunId {
		return nil, errHarnessRpcSessionNone
	}
	return self.moved(agent), nil
}

// Moves the link to agent and says where it is.
func (self *harnessRpcDaemonSession) moved(agent *harnessAgent) *harnessRpcSessionMoved {
	if agent != self.agent {
		self.reach(agent)
	}
	return &harnessRpcSessionMoved{Session: agent.Run().Id(), Agent: agent.Id()}
}

// Closes the agent opened for a link that ended before anything was asked of it, by this link or any other view.
func (self *harnessAgent) closeUnused() bool {
	return self.closeAgentWhere(func() bool {
		return !self.running && len(self.contextNodes) == 0 && len(self.steering) == 0 && len(self.followUps) == 0
	})
}

// Opens the session `ur harness rpc --new` asks for, as `ur harness` opens one for the person: the default model, the
// open threads of the folder the command ran in, and repos made as the person's own.
func (self *Harness) openRpcSession(ctx context.Context, folder string, statement EvsFileStatementFunction) (*harnessAgent, error) {
	spec := &HarnessAgentSpec{Profile: HarnessProfileLocal, fileStatement: statement}
	if folder != "" {
		spec.Folder = threadSessionFolder(ctx, folder)
	}
	if _, member := self.network.(*harnessSidecarNetwork); !member {
		catalog, err := self.router.Catalog(ctx)
		if err != nil {
			return nil, err
		}
		if spec.Model, _ = catalog.Recommended(); spec.Model == "" {
			return nil, ErrHarnessModelUnnamed
		}
	}
	opened, err := self.NewAgent(ctx, spec)
	if err != nil {
		return nil, err
	}
	agent, ok := opened.(*harnessAgent)
	if !ok {
		opened.Close()
		return nil, ErrHarnessAgentUnknown
	}
	return agent, nil
}

// A hosted network's recorded runs.
type harnessRpcSidecarRuns struct {
	sidecar *Sidecar
	// This device, which wrote the runs of the sessions open here.
	sidecarId Id
	current   func() bool
}

// Reads the text the vault holds for agent's open run.
func (self *harnessRpcSidecarRuns) Messages(ctx context.Context, agent *harnessAgent, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	row, open := agent.manageListRow()
	if !open {
		return nil, errHarnessRpcSessionEnded
	}
	return agent.recordedMessages(ctx, &harnessRecordedMessagesArgs{
		Core: self.sidecar, SidecarId: self.sidecarId, Row: row, Command: command, Current: self.current,
	})
}

// Reads the run's verified nodes.
func (self *harnessRpcSidecarRuns) Tree(ctx context.Context, runId Id) ([]*SessionTreeNode, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, err
	}
	vaultId, err := record.SessionReader().VaultId()
	if err != nil {
		return nil, err
	}
	storage, err := self.sidecar.SessionStorage()
	if err != nil {
		return nil, err
	}
	return storage.tree(ctx, vaultId, runId)
}

// Starts the new session in this device's Harness.
func (self *harnessRpcSidecarRuns) Branch(ctx context.Context, spec *SessionContinueSpec) (*SessionContinued, error) {
	continues, err := self.sidecar.SessionContinue()
	if err != nil {
		return nil, err
	}
	return continues.Continue(ctx, spec)
}
