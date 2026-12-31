//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The support conversation's control methods (DESIGN-COMPUTE §28.4, D-SUP-1), as ur daemon serves them to ur support and
// to the apps, over the network's support client (support_client.go), which alone holds the feedback service's token and
// the outbox. cli/cmd_support_conversation.go says what each form of ur's calls and what the apps' own acts are. A
// caller with a harness process among its ancestors reads its agent's items alone, sends as its run and never acts as the
// person. The record's erasure of a deleted item (support_erase.go) is the person's second act beside them, and
// support_daemon_logs.go holds the support log's methods.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

// The support conversation's control methods.
const (
	DaemonMethodSupportCaller       = "support.caller"
	DaemonMethodSupportList         = "support.ls"
	DaemonMethodSupportShow         = "support.show"
	DaemonMethodSupportReadingScope = "support.reading_scope"
	DaemonMethodSupportPage         = "support.page"
	DaemonMethodSupportMarkRead     = "support.mark_read"
	DaemonMethodSupportSend         = "support.send"
	DaemonMethodSupportAgentSend    = "support.agent_send"
	DaemonMethodSupportDelete       = "support.delete"
	DaemonMethodSupportState        = "support.state"
	DaemonMethodSupportStateWatch   = "support.state_watch"
	DaemonMethodSupportWake         = "support.wake"
	DaemonMethodSupportSettings     = "support.settings"
	DaemonMethodSupportSet          = "support.set"
	DaemonMethodSupportWatch        = "support.watch"
	DaemonMethodSupportReport       = "support.report"
	DaemonMethodSupportAgentReport  = "support.agent_report"
	DaemonMethodSupportResend       = "support.resend"
	DaemonMethodSupportDiscard      = "support.discard"
	// automatic reports, each the person's alone: the grants, their change, and what would go (support_auto.go)
	DaemonMethodSupportAuto        = "support.auto"
	DaemonMethodSupportAutoSet     = "support.auto_set"
	DaemonMethodSupportAutoPreview = "support.auto_preview"
)

// The control methods of the record's erasure.
const (
	DaemonMethodSupportErase         = "support.erase"
	DaemonMethodSupportEraseProgress = "support.erase_progress"
)

// The person's acts, refused to a caller with a harness process among its ancestors (§28.6).
var ErrDaemonSupportPersonOnly = errors.New("only you can do this, at your own terminal, not a program that an agent started")

// The call's params, strictly: a member no method names is refused.
func decodeDaemonSupportParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("more than one value")
	}
	return nil
}

// The conversation methods' params.
type DaemonSupportParams struct {
	Network string `json:"network,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Status  string `json:"status,omitempty"`
	Text    string `json:"text,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Logs    bool   `json:"logs,omitempty"`
	// each file an app's person chose, its base name and bytes; ur names its files in paths instead, which an agent's
	// message must
	Files []*DaemonSupportFile `json:"files,omitempty"`
	// each file ur names, by its absolute path, which the daemon reads: the person's where they name it, a harness
	// process's beneath its run's worktree
	Paths []string `json:"paths,omitempty"`
	// report and auto_preview: one of the support log's codes, component.code
	Code string `json:"code,omitempty"`
	// auto_set: on or off, one agent by its name on this device or none for the network, and the days, 0 the default
	Auto  string `json:"auto,omitempty"`
	Agent string `json:"agent,omitempty"`
	Days  int    `json:"days,omitempty"`
	// auto_set: the network's indexer enclave instead, an Owner's or Admin's
	Indexer bool `json:"indexer,omitempty"`
	// a person's message the scan warned on, which the person confirmed
	SecretConfirmed bool   `json:"secret_confirmed,omitempty"`
	Agents          string `json:"agents,omitempty"`
	AgentLogs       string `json:"agent_logs,omitempty"`
	// watch: replies' text too, tainting first
	Notes bool `json:"notes,omitempty"`
	// state_watch: the revision the caller last read, 0 for none; watch: the one its last reply named, 0 to begin now
	Revision uint64 `json:"revision,omitempty"`
	// page: the cursor the page before answered, empty for the first page, and the most items, 0 for
	// SupportSettings.PageItemCount
	After string `json:"after,omitempty"`
	Limit int    `json:"limit,omitempty"`
	// mark_read: the seq the person read through
	Seq uint32 `json:"seq,omitempty"`
	// resend and discard: the message not sent, by its client_ref
	ClientRef string `json:"client_ref,omitempty"`
	// The screen's selected enrollment and its original person's open reading scope.
	SidecarId    string `json:"sidecar_id,omitempty"`
	Generation   int64  `json:"generation,omitempty"`
	MemberId     Id     `json:"member_id,omitzero"`
	ReadingScope string `json:"reading_scope,omitempty"`
}

// An app's reading scope for the selected enrollment.
type DaemonSupportReadingScopeReply struct {
	ReadingScope string `json:"reading_scope"`
}

// The daemon's request context also refuses a caller whose control session has ended.
type daemonSupportReadingContext struct {
	context.Context
	sessionDone <-chan struct{}
}

// Checks the control connection synchronously at the read mark's commit boundary.
func (self daemonSupportReadingContext) Err() error {
	select {
	case <-self.sessionDone:
		return context.Canceled
	default:
		return self.Context.Err()
	}
}

// Ends a scope acquisition's bounded waits on control-session loss.
func daemonSupportReadingCallContext(ctx context.Context, sessionDone <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	if sessionDone != nil {
		go func() {
			select {
			case <-sessionDone:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return daemonSupportReadingContext{Context: ctx, sessionDone: sessionDone}, cancel
}

// support.watch's reply: the updates after the revision the call named, each with a reply's text where notes asked for
// it, and the revision to name next, so none told between two calls is lost.
type DaemonSupportWatchReply struct {
	Updates  []*DaemonSupportWatchLine `json:"updates"`
	Revision uint64                    `json:"revision,omitempty"`
}

// One update as watch prints it.
type DaemonSupportWatchLine struct {
	Update *SupportUpdate `json:"update"`
	// a note's text, with --notes alone
	Note string `json:"note,omitempty"`
}

// One file ur read for a message.
type DaemonSupportFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// support.caller's reply: whether the caller runs under a harness.
type DaemonSupportCallerReply struct {
	UnderHarness bool `json:"under_harness"`
}

// support.ls's reply.
type DaemonSupportListReply struct {
	Items []*SupportItemStub `json:"items"`
	// The person's list alone: each message not yet posted, whole (AN-41).
	Outbox []*SupportPageOutbox `json:"outbox,omitempty"`
}

// The network's support client, or why there is none.
func daemonSupportClient(call *DaemonCall) (*SupportClient, error) {
	if call.Sidecar == nil {
		return nil, errors.New("no sidecar runs for this network")
	}
	client, err := call.Sidecar.Support()
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	return client, nil
}

// The conversation's methods, over the daemon's hosted networks.
func DaemonSupportConversationMethods() []*DaemonMethod {
	daemonOf := func(call *DaemonCall) []*Sidecar {
		hosted := []*Sidecar{}
		for _, network := range call.Networks {
			hosted = append(hosted, network.Sidecar)
		}
		if call.Sidecar != nil {
			hosted = append(hosted, call.Sidecar)
		}
		return hosted
	}
	underHarness := func(ctx context.Context, call *DaemonCall) bool {
		if call.Hello == nil || call.Hello.PeerPid <= 0 {
			return true
		}
		for _, hosted := range daemonOf(call) {
			if hosted.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
				return true
			}
		}
		return false
	}
	agentName := func(call *DaemonCall) string {
		if call.Agent != nil && call.Agent.Label != "" {
			return call.Agent.Label
		}
		return "harness"
	}
	decode := func(call *DaemonCall) (*DaemonSupportParams, *SupportClient, error) {
		params := &DaemonSupportParams{}
		if err := decodeDaemonSupportParams(call, params); err != nil {
			return nil, nil, err
		}
		client, err := daemonSupportClient(call)
		return params, client, err
	}
	// decode's, for the person's own call alone: a control session's, as a harness that no run binds yet has no process
	// underHarness finds
	personOf := func(ctx context.Context, call *DaemonCall) (*DaemonSupportParams, *SupportClient, error) {
		if call.Hello == nil || call.Hello.Mode != DaemonModeControl || underHarness(ctx, call) {
			return nil, nil, ErrDaemonSupportPersonOnly
		}
		return decode(call)
	}
	readingParams := func(ctx context.Context, call *DaemonCall) (*DaemonSupportParams, error) {
		if call.Hello == nil || call.Hello.Mode != DaemonModeControl || underHarness(ctx, call) {
			return nil, ErrDaemonSupportPersonOnly
		}
		params := &DaemonSupportParams{}
		if err := decodeDaemonSupportParams(call, params); err != nil {
			return nil, err
		}
		if call.Sidecar == nil || call.NetworkId == (Id{}) || !ToolIdNames(params.Network, call.NetworkId) {
			return nil, ErrSupportUnavailable
		}
		return params, nil
	}
	// The answer to surface's send or report on client: a refusal as a reply ur and the apps read, the release's switch
	// off among them, and any other error as the call's.
	answerOf := func(client *SupportClient, surface SupportSurface) func(result *SupportSendResult, err error) (any, error) {
		return func(result *SupportSendResult, err error) (any, error) {
			reply, err := client.SendAnswer(surface, result, err)
			if err != nil {
				return nil, err
			}
			return reply, nil
		}
	}
	// The agent a harness's process sends as, and the run its ancestry binds, whose taint goes on the message: nil for
	// none, and an error where it can't be told, which sends nothing.
	agentOf := func(ctx context.Context, call *DaemonCall, where string) (*SupportSender, *RunFile, error) {
		sender := &SupportSender{AgentName: agentName(call), Where: where}
		if call.Agent != nil {
			sender.AgentId = call.Agent.Id
		}
		if call.Hello == nil || call.Hello.PeerPid <= 0 {
			return sender, nil, nil
		}
		run, err := call.Sidecar.SupportCallerRun(ctx, int(call.Hello.PeerPid))
		return sender, run, err
	}
	send := func(ctx context.Context, call *DaemonCall, surface SupportSurface) (any, error) {
		params, client, err := decode(call)
		if err != nil {
			return nil, err
		}
		answer := answerOf(client, surface)
		args := &SupportSendArgs{
			Surface: surface, Text: params.Text, Entry: params.Entry, Kind: params.Kind, Logs: params.Logs,
			SecretConfirmed: params.SecretConfirmed,
		}
		if surface == SupportSurfacePerson {
			// the person's own: an app's chosen bytes, and ur's files where the person named them
			for _, file := range params.Files {
				args.Files = append(args.Files, &SupportFile{Name: file.Name, Data: file.Data})
			}
			if 0 < len(params.Paths) {
				files, err := SupportReadPersonFiles(params.Paths, client.Settings())
				if err != nil {
					return answer(nil, err)
				}
				args.Files = append(args.Files, files...)
			}
			return answer(client.Send(ctx, args))
		}
		// a harness process's: its run's message, its files read beneath the run's worktree as the Harness's file
		// tools read them, never bytes it read itself
		if 0 < len(params.Files) {
			return answer(nil, &SupportRefusalError{Refusal: SupportRefusalFileRefused})
		}
		sender, run, err := agentOf(ctx, call, "ur support send")
		if err != nil {
			return answer(nil, err)
		}
		args.Sender = sender
		if run != nil {
			args.Run = SupportRunOfFile(run.RunId, run)
		}
		if 0 < len(params.Paths) {
			root := ""
			switch {
			case run != nil && run.Worktree != "":
				root = run.Worktree
			case call.Hello != nil:
				root = call.Hello.Cwd
			}
			files, err := SupportReadFiles(root, params.Paths, client.Settings())
			if err != nil {
				return answer(nil, err)
			}
			args.Files = files
		}
		return answer(client.Send(ctx, args))
	}
	report := func(ctx context.Context, call *DaemonCall, surface SupportSurface) (any, error) {
		params, client, err := decode(call)
		if err != nil {
			return nil, err
		}
		args := &SupportReportArgs{Surface: surface, Code: params.Code, Host: daemonSupportLogHost()}
		if surface != SupportSurfacePerson {
			if args.Sender, args.Run, err = agentOf(ctx, call, "ur support report"); err != nil {
				return answerOf(client, surface)(nil, err)
			}
		}
		return answerOf(client, surface)(client.Report(ctx, args))
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodSupportCaller,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return &DaemonSupportCallerReply{UnderHarness: underHarness(ctx, call)}, nil
			},
		},
		{
			Name:    DaemonMethodSupportList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				args := &SupportListArgs{Status: params.Status}
				if underHarness(ctx, call) {
					args.AgentName = agentName(call)
				}
				items, err := client.List(args)
				if err != nil {
					return nil, err
				}
				reply := &DaemonSupportListReply{Items: items}
				if args.AgentName == "" {
					// the person's outbox whole; a list without it still answers its stubs, as before it carried one
					if outbox, err := client.Outbox(ctx); err == nil {
						reply.Outbox = outbox
					}
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodSupportShow,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				args := &SupportReadArgs{Entry: params.Entry}
				if underHarness(ctx, call) {
					args.AgentName = agentName(call)
				}
				// every run the caller's ancestry binds is tainted before a reply's text returns (§28.9)
				args.Taint = func(ctx context.Context) error {
					return call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid))
				}
				return client.Read(ctx, args)
			},
		},
		{
			Name:    DaemonMethodSupportReadingScope,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				sidecarId, err := ParseId(params.SidecarId)
				if err != nil || sidecarId == (Id{}) || params.Generation <= 0 {
					return nil, ErrSupportUnavailable
				}
				ctx, cancel := daemonSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				binding, err := call.Sidecar.SupportReadingScopeForNetwork(ctx, call.NetworkId, sidecarId, params.Generation, params.MemberId)
				if err != nil {
					return nil, err
				}
				return &DaemonSupportReadingScopeReply{ReadingScope: binding}, nil
			},
		},
		{
			Name:    DaemonMethodSupportPage,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				if params.ReadingScope == "" {
					return nil, ErrSupportUnavailable
				}
				ctx, cancel := daemonSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				page, err := call.Sidecar.SupportPageForNetwork(ctx, call.NetworkId, &SupportPageArgs{
					After: params.After, Limit: params.Limit, Status: params.Status, ReadingScope: params.ReadingScope,
				})
				if err != nil {
					return nil, err
				}
				return page, nil
			},
		},
		{
			Name:    DaemonMethodSupportMarkRead,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, ErrDaemonSupportPersonOnly
				}
				ctx, cancel := daemonSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				return nil, call.Sidecar.SupportMarkReadInScopeForNetwork(ctx, call.NetworkId, params.ReadingScope, params.Entry, params.Seq, nil)
			},
		},
		{
			Name:    DaemonMethodSupportSend,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				return send(ctx, call, SupportSurfacePerson)
			},
		},
		{
			Name:    DaemonMethodSupportAgentSend,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				// a harness's process: its run's message, which the person decides (Q-SUP-8)
				return send(ctx, call, SupportSurfaceCliHarness)
			},
		},
		{
			Name:    DaemonMethodSupportReport,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				return report(ctx, call, SupportSurfacePerson)
			},
		},
		{
			Name:    DaemonMethodSupportAgentReport,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				// a harness's process: an agent's report, which needs the person's grant (support_auto.go)
				return report(ctx, call, SupportSurfaceCliHarness)
			},
		},
		{
			Name:    DaemonMethodSupportWatch,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				if params.Notes {
					// a reply's text reaches the caller only once every run its ancestry binds is tainted (§28.9)
					if err := call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid)); err != nil {
						return nil, err
					}
				}
				watchCtx, cancel := daemonSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				watchCtx, cancelWait := context.WithTimeout(watchCtx, client.Settings().WatchWait)
				defer cancelWait()
				// from a harness's process, its agent's items alone, read in the agent's name, as support.ls and support.show
				readerName := ""
				watch := client.WatchUpdates
				if underHarness(ctx, call) {
					readerName = agentName(call)
					watch = func(ctx context.Context, revision uint64, entry string) ([]*SupportUpdate, uint64) {
						return client.WatchAgentUpdates(ctx, revision, entry, readerName)
					}
				}
				updates, revision := watch(watchCtx, params.Revision, params.Entry)
				reply := &DaemonSupportWatchReply{Updates: []*DaemonSupportWatchLine{}, Revision: revision}
				for _, update := range updates {
					reply.Updates = append(reply.Updates, &DaemonSupportWatchLine{Update: update})
				}
				if params.Notes {
					for _, line := range reply.Updates {
						if line.Update.Type != "note" || line.Update.Seq == 0 {
							continue
						}
						read, err := client.Read(ctx, &SupportReadArgs{Entry: line.Update.Entry, After: line.Update.Seq - 1, AgentName: readerName})
						if err == nil && 0 < len(read.Messages) {
							line.Note = read.Messages[0].Text
						}
					}
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodSupportResend,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return answerOf(client, SupportSurfacePerson)(client.Resend(ctx, params.ClientRef))
			},
		},
		{
			Name:    DaemonMethodSupportDiscard,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return nil, client.Discard(ctx, params.ClientRef)
			},
		},
		{
			Name:    DaemonMethodSupportDelete,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return nil, client.Delete(ctx, params.Entry)
			},
		},
		{
			Name:    DaemonMethodSupportState,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.State()
			},
		},
		{
			Name:    DaemonMethodSupportStateWatch,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				waitCtx, cancel := context.WithTimeout(ctx, client.Settings().WatchWait)
				defer cancel()
				// the poll ends with its session, as support.watch's does; this ends with the poll
				go func() {
					select {
					case <-call.SessionDone:
						cancel()
					case <-waitCtx.Done():
					}
				}()
				change, err := client.AwaitStateChange(waitCtx, params.Revision)
				if err != nil {
					return nil, err
				}
				return change, nil
			},
		},
		{
			Name:    DaemonMethodSupportWake,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.PassiveWakeView(), nil
			},
		},
		{
			Name:    DaemonMethodSupportSettings,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.PersonSettings()
			},
		},
		{
			Name:    DaemonMethodSupportSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, ErrDaemonSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				change := &SupportPersonChange{}
				for _, named := range []struct {
					value string
					set   **bool
				}{{value: params.Agents, set: &change.Agents}, {value: params.AgentLogs, set: &change.AgentLogs}} {
					switch named.value {
					case "":
					case "on", "off":
						on := named.value == "on"
						*named.set = &on
					default:
						return nil, errors.New("--agents and --agent-logs take on or off")
					}
				}
				return client.ChangePersonKey(change)
			},
		},
		{
			Name:    DaemonMethodSupportAuto,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				_, client, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				return client.AutomaticReports(ctx)
			},
		},
		{
			Name:    DaemonMethodSupportAutoSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				args := &SupportAutoSetArgs{Agent: params.Agent, Days: params.Days, Indexer: params.Indexer}
				switch params.Auto {
				case "on":
					args.On = true
				case "off":
				default:
					return nil, errors.New("automatic reports are turned on or off")
				}
				return client.SetAutomaticReports(ctx, args)
			},
		},
		{
			Name:    DaemonMethodSupportAutoPreview,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, client, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				return client.PreviewAutomaticReports(ctx, params.Code)
			},
		},
	}
}

// The erasure methods' params.
type DaemonSupportEraseParams struct {
	Network string `json:"network,omitempty"`
	// erase: the deleted item's entry
	Entry string `json:"entry,omitempty"`
	// erase_progress: the erasure support.erase answered
	ErasureId string `json:"erasure_id,omitempty"`
}

// The erasure methods, over the daemon's hosted networks.
func DaemonSupportEraseMethods() []*DaemonMethod {
	// the person's own, at a control session whose caller no hosted network's harness runs above
	personOf := func(ctx context.Context, call *DaemonCall) (*DaemonSupportEraseParams, error) {
		if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.PeerPid <= 0 {
			return nil, ErrDaemonSupportPersonOnly
		}
		hosted := []*Sidecar{}
		for _, network := range call.Networks {
			hosted = append(hosted, network.Sidecar)
		}
		if call.Sidecar != nil {
			hosted = append(hosted, call.Sidecar)
		}
		for _, running := range hosted {
			if running.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
				return nil, ErrDaemonSupportPersonOnly
			}
		}
		if call.Sidecar == nil {
			return nil, errors.New("no sidecar runs for this network")
		}
		params := &DaemonSupportEraseParams{}
		if err := decodeDaemonSupportParams(call, params); err != nil {
			return nil, err
		}
		return params, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodSupportErase,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, ErrDaemonSupportPersonOnly
				}
				erasure, err := call.Sidecar.SupportEraseRecord(ctx, &SupportEraseRecordArgs{Entry: params.Entry, Confirmed: true})
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
		{
			Name:    DaemonMethodSupportEraseProgress,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				erasureId, err := ParseId(params.ErasureId)
				if err != nil {
					return nil, ErrSupportEraseUnknown
				}
				erasure, err := call.Sidecar.SupportEraseRecordProgress(ctx, erasureId)
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
	}
}
