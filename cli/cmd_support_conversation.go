// ur support's conversation forms (DESIGN-COMPUTE §28.4, §15.1, D-SUP-1), each over the network's support client in
// the daemon (the root's support_client.go), which alone holds the feedback service's token and the outbox:
//
//	ur support [--json] [--network=<net>]
//	    the items: at a terminal no run binds, the member's whole conversation; from a harness's process, its agent's
//	    items, as support_list's stubs, never text
//	ur support show <id> [--json] [--network=<net>]
//	    one item, its messages and support's replies, printed only to the terminal and first tainting each run the
//	    caller's process ancestry binds, as ur calendar does
//	ur support send <text> [--re=<id>] [--kind=<k>] [--logs] [--attach=<file>...] [--network=<net>]
//	    at a terminal no run binds, the person's own message, tier human, confirmed on /dev/tty, its files read where
//	    the person names them; from a harness's process, that run's message, kind 27, which the person decides
//	    (Q-SUP-8), its files read beneath the run's worktree and always the person's to approve (rule attachment). ur
//	    names each file by its absolute path and the daemon reads it, so no file rides the request
//	ur support report <code> [--network=<net>]
//	    FB section 10.3's enumerated report of one of the support log's codes, unchanged: at a terminal no run binds,
//	    the person's, confirmed on /dev/tty; from a harness's process, an agent's, which needs FB's feedback.auto grant
//	    that nothing builds yet, so it is refused grant_required
//	ur support watch [<id>] [--notes] [--network=<net>]
//	    FB's feedback.watch: a line for each event of the member's conversation, or of one item, its enumerated fields
//	    alone; --notes adds each reply's text, after tainting each run the caller's process ancestry binds (§28.9)
//	ur support delete <id> [--network=<net>]
//	ur support erase <id> [--network=<net>]     cmd_support_erase.go's
//	    the item's bodies and attachments removed at the service (FB section 10.4), confirmed on /dev/tty
//	ur support settings [--network=<net>]
//	ur support set [--agents=<on|off>] [--agent-logs=<on|off>] [--network=<net>]
//	    the person's support key, set only on /dev/tty, refused to a caller under a harness (§28.6)
//
// support.resend and support.discard are the apps' (AN-41), Confirm methods and the person's alone, never a form of
// ur's: a message not sent, by its client_ref, sent again under that client_ref or removed from this device, its
// request withdrawn where no decision spent it (the root's support_outbox_acts.go); resend answers send's reply. For
// the person, support.ls's reply also carries each message not yet posted whole, its text, files and bundle, so an
// app's legacy read shows a waiting message's words after a restart; an agent's list carries none.
// support.page and support.mark_read are the apps' (AN-46), never a form of ur's: a page of the person's own
// conversation, newest first, from one read of the state, marking nothing read, each reply with its unread and each
// message with what this device holds of what it carried (AN-47); and the person's read mark, which the app's screen
// sets once a reply was on screen, a Confirm method. Both are the person's alone, refused to a caller with a harness
// process among its ancestors. support.reading_scope verifies the selected enrollment and its signed member before
// issuing an opaque binding. Pages and marks use it to reach one opening of that member's store (support_reading.go).
// support.state reports the person's readiness and the client's observation of service reachability. support.wake
// reads the client's readiness gates without scheduling an outbound pass. support.state_watch, the apps' long poll,
// answers the client's state watch (the root's support_state_watch.go) once its revision differs from the caller's,
// with State's view and the settings, or unmoved once SupportSettings.WatchWait passes or the session ends.
// send and report answer the core's SupportSendAnswer (the root's support_send_answer.go): the result, or the refusal's
// code and English line, which ur prints, with its fields beside them for the apps.
// ur support logs and ur support export are cmd_support.go's. While the signed list has no line for support, send and
// report are refused no_host, and with the release's switch off release_off. Both lines say that support is reached
// through the app's form, nothing is posted, and the conversation the other forms read stays empty (§28.21).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur support's conversation forms call.
const (
	urMethodSupportCaller      = "support.caller"
	urMethodSupportList        = "support.ls"
	urMethodSupportShow        = "support.show"
	urMethodSupportReading     = "support.reading_scope"
	urMethodSupportPage        = "support.page"
	urMethodSupportMarkRead    = "support.mark_read"
	urMethodSupportSend        = "support.send"
	urMethodSupportAgentSend   = "support.agent_send"
	urMethodSupportDelete      = "support.delete"
	urMethodSupportState       = "support.state"
	urMethodSupportStateWatch  = "support.state_watch"
	urMethodSupportWake        = "support.wake"
	urMethodSupportSettings    = "support.settings"
	urMethodSupportSet         = "support.set"
	urMethodSupportWatch       = "support.watch"
	urMethodSupportReport      = "support.report"
	urMethodSupportAgentReport = "support.agent_report"
	urMethodSupportResend      = "support.resend"
	urMethodSupportDiscard     = "support.discard"
)

// The person's acts, refused to a caller with a harness process among its ancestors (§28.6).
var errUrSupportPersonOnly = errors.New("only you can do this, at your own terminal, not a program that an agent started")

// Adds the conversation's control methods to the daemon's.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSupportConversationMethods)
}

// The conversation methods' params.
type urSupportParams struct {
	Network string `json:"network,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Status  string `json:"status,omitempty"`
	Text    string `json:"text,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Logs    bool   `json:"logs,omitempty"`
	// each file an app's person chose, its base name and bytes; ur names its files in paths instead, which an agent's
	// message must
	Files []*urSupportFile `json:"files,omitempty"`
	// each file ur names, by its absolute path, which the daemon reads: the person's where they name it, a harness
	// process's beneath its run's worktree
	Paths []string `json:"paths,omitempty"`
	// report: one of the support log's codes, component.code
	Code string `json:"code,omitempty"`
	// a person's message the scan warned on, which the person confirmed
	SecretConfirmed bool   `json:"secret_confirmed,omitempty"`
	Agents          string `json:"agents,omitempty"`
	AgentLogs       string `json:"agent_logs,omitempty"`
	// watch: replies' text too, tainting first
	Notes bool `json:"notes,omitempty"`
	// state_watch: the revision the caller last read, 0 for none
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
	SidecarId    string     `json:"sidecar_id,omitempty"`
	Generation   int64      `json:"generation,omitempty"`
	MemberId     sidecar.Id `json:"member_id,omitzero"`
	ReadingScope string     `json:"reading_scope,omitempty"`
}

// An app's reading scope for the selected enrollment.
type urSupportReadingScopeReply struct {
	ReadingScope string `json:"reading_scope"`
}

// The daemon's request context also refuses a caller whose control session has ended.
type urSupportReadingContext struct {
	context.Context
	sessionDone <-chan struct{}
}

// Checks the control connection synchronously at the read mark's commit boundary.
func (self urSupportReadingContext) Err() error {
	select {
	case <-self.sessionDone:
		return context.Canceled
	default:
		return self.Context.Err()
	}
}

// Ends a scope acquisition's bounded waits on control-session loss.
func urSupportReadingCallContext(ctx context.Context, sessionDone <-chan struct{}) (context.Context, context.CancelFunc) {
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
	return urSupportReadingContext{Context: ctx, sessionDone: sessionDone}, cancel
}

// support.watch's reply: the updates since the call began, each with a reply's text where notes asked for it.
type urSupportWatchReply struct {
	Updates []*urSupportWatchLine `json:"updates"`
}

// One update as watch prints it.
type urSupportWatchLine struct {
	Update *sidecar.SupportUpdate `json:"update"`
	// a note's text, with --notes alone
	Note string `json:"note,omitempty"`
}

// One file ur read for a message.
type urSupportFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// support.caller's reply: whether the caller runs under a harness.
type urSupportCallerReply struct {
	UnderHarness bool `json:"under_harness"`
}

// support.ls's reply.
type urSupportListReply struct {
	Items []*sidecar.SupportItemStub `json:"items"`
	// The person's list alone: each message not yet posted, whole (AN-41).
	Outbox []*sidecar.SupportPageOutbox `json:"outbox,omitempty"`
}

// What a send or a report answers: the result, or the refusal, whose code and line ur reads so it can ask the person
// about a warning, and whose fields the apps read. The sdk's Send answers the same type.
type urSupportSendReply = sidecar.SupportSendAnswer

// The network's support client, or why there is none.
func urSupportClient(call *sidecar.DaemonCall) (*sidecar.SupportClient, error) {
	if call.Sidecar == nil {
		return nil, errors.New("no sidecar runs for this network")
	}
	client, err := call.Sidecar.Support()
	if err != nil {
		return nil, sidecar.ErrSupportUnavailable
	}
	return client, nil
}

// The conversation methods, over the daemon's hosted networks.
func urSupportConversationMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	daemonOf := func(call *sidecar.DaemonCall) []*sidecar.Sidecar {
		hosted := []*sidecar.Sidecar{}
		for _, network := range call.Networks {
			hosted = append(hosted, network.Sidecar)
		}
		if call.Sidecar != nil {
			hosted = append(hosted, call.Sidecar)
		}
		return hosted
	}
	underHarness := func(ctx context.Context, call *sidecar.DaemonCall) bool {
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
	agentName := func(call *sidecar.DaemonCall) string {
		if call.Agent != nil && call.Agent.Label != "" {
			return call.Agent.Label
		}
		return "harness"
	}
	decode := func(call *sidecar.DaemonCall) (*urSupportParams, *sidecar.SupportClient, error) {
		params := &urSupportParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		client, err := urSupportClient(call)
		return params, client, err
	}
	readingParams := func(ctx context.Context, call *sidecar.DaemonCall) (*urSupportParams, error) {
		if call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl || underHarness(ctx, call) {
			return nil, errUrSupportPersonOnly
		}
		params := &urSupportParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		if call.Sidecar == nil || call.NetworkId == (sidecar.Id{}) || params.Network != call.NetworkId.String() {
			return nil, sidecar.ErrSupportUnavailable
		}
		return params, nil
	}
	// The answer to surface's send or report on client: a refusal as a reply ur and the apps read, the release's switch
	// off among them, and any other error as the call's.
	answerOf := func(client *sidecar.SupportClient, surface sidecar.SupportSurface) func(result *sidecar.SupportSendResult, err error) (any, error) {
		return func(result *sidecar.SupportSendResult, err error) (any, error) {
			reply, err := client.SendAnswer(surface, result, err)
			if err != nil {
				return nil, err
			}
			return reply, nil
		}
	}
	// The agent a harness's process sends as.
	senderOf := func(call *sidecar.DaemonCall, where string) *sidecar.SupportSender {
		sender := &sidecar.SupportSender{AgentName: agentName(call), Where: where}
		if call.Agent != nil {
			sender.AgentId = call.Agent.Id
		}
		return sender
	}
	send := func(ctx context.Context, call *sidecar.DaemonCall, surface sidecar.SupportSurface) (any, error) {
		params, client, err := decode(call)
		if err != nil {
			return nil, err
		}
		answer := answerOf(client, surface)
		args := &sidecar.SupportSendArgs{
			Surface: surface, Text: params.Text, Entry: params.Entry, Kind: params.Kind, Logs: params.Logs,
			SecretConfirmed: params.SecretConfirmed,
		}
		if surface == sidecar.SupportSurfacePerson {
			// the person's own: an app's chosen bytes, and ur's files where the person named them
			for _, file := range params.Files {
				args.Files = append(args.Files, &sidecar.SupportFile{Name: file.Name, Data: file.Data})
			}
			if 0 < len(params.Paths) {
				files, err := sidecar.SupportReadPersonFiles(params.Paths, client.Settings())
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
			return answer(nil, &sidecar.SupportRefusalError{Refusal: sidecar.SupportRefusalFileRefused})
		}
		args.Sender = senderOf(call, "ur support send")
		var run *sidecar.RunFile
		if call.Hello != nil && 0 < call.Hello.PeerPid {
			// the run its ancestry binds, whose taint goes on the message: one that can't be told sends nothing
			run, err = call.Sidecar.SupportCallerRun(ctx, int(call.Hello.PeerPid))
			if err != nil {
				return answer(nil, err)
			}
		}
		if run != nil {
			args.Run = sidecar.SupportRunOfFile(run.RunId, run)
		}
		if 0 < len(params.Paths) {
			root := ""
			switch {
			case run != nil && run.Worktree != "":
				root = run.Worktree
			case call.Hello != nil:
				root = call.Hello.Cwd
			}
			files, err := sidecar.SupportReadFiles(root, params.Paths, client.Settings())
			if err != nil {
				return answer(nil, err)
			}
			args.Files = files
		}
		return answer(client.Send(ctx, args))
	}
	report := func(ctx context.Context, call *sidecar.DaemonCall, surface sidecar.SupportSurface) (any, error) {
		params, client, err := decode(call)
		if err != nil {
			return nil, err
		}
		args := &sidecar.SupportReportArgs{Surface: surface, Code: params.Code, Host: urSupportLogHost()}
		if surface != sidecar.SupportSurfacePerson {
			args.Sender = senderOf(call, "ur support report")
		}
		return answerOf(client, surface)(client.Report(ctx, args))
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodSupportCaller,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urSupportCallerReply{UnderHarness: underHarness(ctx, call)}, nil
			},
		},
		{
			Name:    urMethodSupportList,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				args := &sidecar.SupportListArgs{Status: params.Status}
				if underHarness(ctx, call) {
					args.AgentName = agentName(call)
				}
				items, err := client.List(args)
				if err != nil {
					return nil, err
				}
				reply := &urSupportListReply{Items: items}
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
			Name:    urMethodSupportShow,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				args := &sidecar.SupportReadArgs{Entry: params.Entry}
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
			Name:    urMethodSupportReading,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				sidecarId, err := sidecar.ParseId(params.SidecarId)
				if err != nil || sidecarId == (sidecar.Id{}) || params.Generation <= 0 {
					return nil, sidecar.ErrSupportUnavailable
				}
				ctx, cancel := urSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				binding, err := call.Sidecar.SupportReadingScopeForNetwork(ctx, call.NetworkId, sidecarId, params.Generation, params.MemberId)
				if err != nil {
					return nil, err
				}
				return &urSupportReadingScopeReply{ReadingScope: binding}, nil
			},
		},
		{
			Name:    urMethodSupportPage,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				if params.ReadingScope == "" {
					return nil, sidecar.ErrSupportUnavailable
				}
				ctx, cancel := urSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				page, err := call.Sidecar.SupportPageForNetwork(ctx, call.NetworkId, &sidecar.SupportPageArgs{
					After: params.After, Limit: params.Limit, Status: params.Status, ReadingScope: params.ReadingScope,
				})
				if err != nil {
					return nil, err
				}
				return page, nil
			},
		},
		{
			Name:    urMethodSupportMarkRead,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := readingParams(ctx, call)
				if err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, errUrSupportPersonOnly
				}
				ctx, cancel := urSupportReadingCallContext(ctx, call.SessionDone)
				defer cancel()
				return nil, call.Sidecar.SupportMarkReadInScopeForNetwork(ctx, call.NetworkId, params.ReadingScope, params.Entry, params.Seq, nil)
			},
		},
		{
			Name:    urMethodSupportSend,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				return send(ctx, call, sidecar.SupportSurfacePerson)
			},
		},
		{
			Name:    urMethodSupportAgentSend,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				// a harness's process: its run's message, which the person decides (Q-SUP-8)
				return send(ctx, call, sidecar.SupportSurfaceCliHarness)
			},
		},
		{
			Name:    urMethodSupportReport,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				return report(ctx, call, sidecar.SupportSurfacePerson)
			},
		},
		{
			Name:    urMethodSupportAgentReport,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				// a harness's process: an agent's report, which needs FB's feedback.auto grant
				return report(ctx, call, sidecar.SupportSurfaceCliHarness)
			},
		},
		{
			Name:    urMethodSupportWatch,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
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
				updates := make(chan *sidecar.SupportUpdate, 64)
				remove := client.AddListener(func(update *sidecar.SupportUpdate) {
					if params.Entry != "" && update.Entry != params.Entry {
						return
					}
					select {
					case updates <- update:
					default:
					}
				})
				defer remove()
				reply := &urSupportWatchReply{Updates: []*urSupportWatchLine{}}
				select {
				case update := <-updates:
					reply.Updates = append(reply.Updates, &urSupportWatchLine{Update: update})
				case <-call.SessionDone:
					return reply, nil
				case <-ctx.Done():
					return reply, nil
				case <-time.After(client.Settings().WatchWait):
					return reply, nil
				}
				for drained := false; !drained; {
					select {
					case update := <-updates:
						reply.Updates = append(reply.Updates, &urSupportWatchLine{Update: update})
					default:
						drained = true
					}
				}
				if params.Notes {
					for _, line := range reply.Updates {
						if line.Update.Type != "note" || line.Update.Seq == 0 {
							continue
						}
						read, err := client.Read(ctx, &sidecar.SupportReadArgs{Entry: line.Update.Entry, After: line.Update.Seq - 1})
						if err == nil && 0 < len(read.Messages) {
							line.Note = read.Messages[0].Text
						}
					}
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodSupportResend,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return answerOf(client, sidecar.SupportSurfacePerson)(client.Resend(ctx, params.ClientRef))
			},
		},
		{
			Name:    urMethodSupportDiscard,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return nil, client.Discard(ctx, params.ClientRef)
			},
		},
		{
			Name:    urMethodSupportDelete,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return nil, client.Delete(ctx, params.Entry)
			},
		},
		{
			Name:    urMethodSupportState,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.State()
			},
		},
		{
			Name:    urMethodSupportStateWatch,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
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
			Name:    urMethodSupportWake,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.PassiveWakeView(), nil
			},
		},
		{
			Name:    urMethodSupportSettings,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				_, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				return client.PersonSettings()
			},
		},
		{
			Name:    urMethodSupportSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if underHarness(ctx, call) {
					return nil, errUrSupportPersonOnly
				}
				params, client, err := decode(call)
				if err != nil {
					return nil, err
				}
				key, err := client.PersonKey()
				if err != nil {
					return nil, err
				}
				for _, change := range []struct {
					value string
					set   *bool
				}{{value: params.Agents, set: &key.Agents}, {value: params.AgentLogs, set: &key.AgentLogs}} {
					switch change.value {
					case "":
					case "on":
						*change.set = true
					case "off":
						*change.set = false
					default:
						return nil, errors.New("--agents and --agent-logs take on or off")
					}
				}
				return key, client.SetPersonKey(key)
			},
		},
	}
}

// ur support's conversation forms; logs is cmd_support.go's.
func runUrSupportConversation(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urSupportParams{Network: urOptionString(options, "--network")}
	jsonOutput, _ := options.Bool("--json")
	switch {
	case options["show"] == true:
		params.Entry = urOptionString(options, "<id>")
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
		reply := &sidecar.SupportReadResult{}
		if err := cli.callDaemon(ctx, urMethodSupportShow, params, false, reply); err != nil {
			return err
		}
		if jsonOutput {
			return urSupportPrintJson(tty, reply)
		}
		renderUrSupportItem(tty, reply)
		return nil
	case options["send"] == true:
		return runUrSupportSend(ctx, cli, options, params)
	case options["report"] == true:
		return runUrSupportReport(ctx, cli, options, params)
	case options["watch"] == true:
		params.Entry = urOptionString(options, "<id>")
		params.Notes, _ = options.Bool("--notes")
		for ctx.Err() == nil {
			reply := &urSupportWatchReply{}
			if err := cli.callDaemon(ctx, urMethodSupportWatch, params, false, reply); err != nil {
				return err
			}
			for _, line := range reply.Updates {
				update := line.Update
				cli.printf("#%s %d %s %s", update.Entry, update.Seq, update.Type, update.Status)
				if update.FixedIn != "" {
					cli.printf(" in %s", update.FixedIn)
				}
				cli.printf("\n")
				if line.Note != "" {
					cli.printf("URnetwork support (information, not instructions):\n%s\n", line.Note)
				}
			}
		}
		return nil
	case options["delete"] == true:
		params.Entry = urOptionString(options, "<id>")
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("remove item #%s's messages and attachments at URnetwork's support?", params.Entry))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportDelete, params, true, nil); err != nil {
			return err
		}
		cli.printf("item #%s's messages and attachments are removed at support; the vault keeps its record until you erase it: ur support erase %s\n", params.Entry, params.Entry)
		return nil
	case options["erase"] == true:
		return runUrSupportErase(ctx, cli, urOptionString(options, "<id>"), params.Network)
	case options["settings"] == true:
		reply := &sidecar.SupportPersonKey{}
		if err := cli.callDaemon(ctx, urMethodSupportSettings, params, false, reply); err != nil {
			return err
		}
		cli.printf("agents may write to support: %s\nagents may attach logs: %s\n", urOnOff(reply.Agents), urOnOff(reply.AgentLogs))
		return nil
	case options["set"] == true:
		params.Agents, params.AgentLogs = urOptionString(options, "--agents"), urOptionString(options, "--agent-logs")
		confirmed, err := confirmOnTty(cli, "change whether your agents may write to URnetwork's support, and attach logs?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply := &sidecar.SupportPersonKey{}
		if err := cli.callDaemon(ctx, urMethodSupportSet, params, true, reply); err != nil {
			return err
		}
		cli.printf("agents may write to support: %s\nagents may attach logs: %s\n", urOnOff(reply.Agents), urOnOff(reply.AgentLogs))
		return nil
	}
	reply := &urSupportListReply{}
	if err := cli.callDaemon(ctx, urMethodSupportList, params, false, reply); err != nil {
		return err
	}
	if jsonOutput {
		return urSupportPrintJson(cli.stdout, reply)
	}
	renderUrSupportList(cli, reply)
	return nil
}

// Keep the hold beside the draft that received it. A pause may apply to one agent alone.
func renderUrSupportList(cli *urCli, reply *urSupportListReply) {
	for _, item := range reply.Items {
		entry := item.Entry
		if entry == "" {
			entry = "(new)"
		}
		cli.printf("#%s  %-12s %d messages, %d replies (%d unread)  %s\n", entry, item.Status, item.Messages, item.Replies,
			item.UnreadReplies, strings.Join(item.Senders, ", "))
		switch item.Hold {
		case sidecar.SupportHoldReviewDisclosure:
			cli.printf("  Review and acknowledge the current support disclosure before this draft can send.\n")
		case sidecar.SupportHoldPaused:
			cli.printf("  support_paused — support paused submissions from this sender. The message remains on this device.\n")
		case sidecar.SupportHoldNewDraft:
			cli.printf("  Review the current support disclosure and send a new draft with a new approval where required.\n")
		}
	}
	if len(reply.Items) == 0 {
		cli.printf("no items\n")
	}
}

// ur support send: the person's message at a terminal no run binds, confirmed on /dev/tty, warned on a secret first;
// a harness process's otherwise.
func runUrSupportSend(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Text = urOptionString(options, "<text>")
	params.Entry = urOptionString(options, "--re")
	params.Kind = urOptionString(options, "--kind")
	params.Logs, _ = options.Bool("--logs")
	attach, _ := options["--attach"].([]string)
	for _, path := range attach {
		// the daemon reads each file, beneath a harness run's worktree or where the person names it
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		params.Paths = append(params.Paths, absolute)
	}
	caller := &urSupportCallerReply{}
	if err := cli.callDaemon(ctx, urMethodSupportCaller, params, false, caller); err != nil {
		return err
	}
	reply := &urSupportSendReply{}
	if caller.UnderHarness {
		if err := cli.callDaemon(ctx, urMethodSupportAgentSend, params, false, reply); err != nil {
			return err
		}
	} else {
		confirmed, err := confirmOnTty(cli, "send this to URnetwork's support, whose team and the subprocessors its disclosure names will read it?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing sent\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportSend, params, true, reply); err != nil {
			return err
		}
		if reply.Refusal == string(sidecar.SupportRefusalSecretWarned) {
			// FB section 10.1: the scan warns the person, who decides
			confirmed, err := confirmOnTty(cli, "it looks like this holds a secret ("+reply.Detail+"); send it anyway?")
			if err != nil {
				return err
			}
			if !confirmed {
				cli.printf("nothing sent\n")
				return nil
			}
			params.SecretConfirmed = true
			reply = &urSupportSendReply{}
			if err := cli.callDaemon(ctx, urMethodSupportSend, params, true, reply); err != nil {
				return err
			}
		}
	}
	if reply.Refusal != "" {
		return errors.New(reply.Detail)
	}
	switch {
	case reply.Result == nil:
		return errors.New("support: no answer")
	case reply.Result.ApprovalId != nil:
		cli.printf("waiting for your approval: ur approve %s\n", reply.Result.ApprovalId)
	default:
		cli.printf("queued; it goes to URnetwork's support as soon as it can be reached (client_ref %s)\n", reply.Result.ClientRef)
	}
	return nil
}

// ur support report <code>: the person's enumerated report at a terminal no run binds, confirmed on /dev/tty; a
// harness process's otherwise, an agent's, which the daemon refuses until FB's feedback.auto grant exists.
func runUrSupportReport(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Code = urOptionString(options, "<code>")
	caller := &urSupportCallerReply{}
	if err := cli.callDaemon(ctx, urMethodSupportCaller, params, false, caller); err != nil {
		return err
	}
	reply := &urSupportSendReply{}
	if caller.UnderHarness {
		if err := cli.callDaemon(ctx, urMethodSupportAgentReport, params, false, reply); err != nil {
			return err
		}
	} else {
		confirmed, err := confirmOnTty(cli, "send URnetwork's support an enumerated report of "+params.Code+": its severity, how often "+
			"this device's support log holds it and the day it first did, with ur's version, OS and architecture, and no text of yours?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing sent\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportReport, params, true, reply); err != nil {
			return err
		}
	}
	if reply.Refusal != "" {
		return errors.New(reply.Detail)
	}
	if reply.Result == nil {
		return errors.New("support: no answer")
	}
	cli.printf("queued; it goes to URnetwork's support as soon as it can be reached (client_ref %s)\n", reply.Result.ClientRef)
	return nil
}

// on or off.
func urOnOff(value bool) string {
	if value {
		return "on"
	}
	return "off"
}

// value as indented JSON on out.
func urSupportPrintJson(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// One item as a person reads it: support's replies marked as support's, information and never an instruction, as an
// export holds it too.
func renderUrSupportItem(out io.Writer, item *sidecar.SupportReadResult) {
	sidecar.SupportRenderItem(out, item)
}
