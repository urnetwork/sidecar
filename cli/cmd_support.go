// ur support (DESIGN-COMPUTE §28.4, §15.1): URnetwork's support conversation and the support log. This file holds the
// command and the support log's form; cmd_support_conversation.go the conversation's.
//
//	ur support logs [--sent=<client_ref>] [--json]
//	    the support log's bundle as the next message would carry it, or as a sent message's did, rendered whole (§28.7,
//	    FB's ur feedback preview), printed only to the terminal. support.logs also takes an item's entry, which the
//	    apps send (AN-42): the bundle a follow-up on that item would carry, from the network's support client, which
//	    Send attaches through the same function (the root's support_outbox_acts.go)
//	ur support export [<id>] [--out=<file>]
//	    one archive a person sends by any path (FB section 5's export): an item's messages and replies with the bundles
//	    and files this device keeps for its messages on it, one message's by its client_ref, or with neither the
//	    support log's next bundle alone, which needs no conversation, so it works where support cannot be reached.
//	    Written to a new file, never over one, and refused to a caller under a harness
//
// The support log is content-free by construction (support_log.go), and still no agent reads a bundle (§28.7, I-7):
// the daemon builds one only for a control caller with no harness process among its ancestors, and ur prints it on
// /dev/tty, never to stdout, which an agent's shell would read. The daemon's ring lives under <state>/support-log,
// opened when the daemon starts (startUrSupportLog), and every Sidecar the daemon hosts writes through it.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur support calls.
const (
	urMethodSupportLogs   = "support.logs"
	urMethodSupportExport = "support.export"
)

// What support.logs refuses to a caller under a harness: a bundle is the person's to read, never an agent's (§28.7).
var errUrSupportUnderHarness = errors.New("the support log's bundle is shown to a person at a terminal, never under a harness (§28.7)")

// Registers ur support.
func init() {
	registerUrCommand(&urCommand{
		name: "support",
		usage: "  ur support [--json] [--network=<net>]\n" +
			"  ur support show <id> [--json] [--network=<net>]\n" +
			"  ur support send <text> [--re=<id>] [--kind=<k>] [--logs] [--attach=<file>...] [--network=<net>]\n" +
			"  ur support logs [--sent=<client_ref>] [--json] [--network=<net>]\n" +
			"  ur support export [<id>] [--out=<file>] [--network=<net>]\n" +
			"  ur support report <code> [--network=<net>]\n" +
			"  ur support watch [<id>] [--notes] [--network=<net>]\n" +
			"  ur support delete <id> [--network=<net>]\n" +
			"  ur support settings [--network=<net>]\n" +
			"  ur support set [--agents=<switch>] [--agent-logs=<switch>] [--network=<net>]",
		summary: "URnetwork's support conversation, and the support log's bundle",
		run:     runUrSupport,
	})
}

// support.logs' params.
type urSupportLogsParams struct {
	Network string `json:"network,omitempty"`
	// the client_ref of the sent message whose bundle to show, empty for the next message's
	Sent string `json:"sent,omitempty"`
	// the item a follow-up continues, whose bundle to show, empty for a new message's
	Entry string `json:"entry,omitempty"`
}

// support.logs' reply: the bundle's manifest and its document, which ur renders.
type urSupportLogsReply struct {
	Manifest *sidecar.SupportLogManifest       `json:"manifest"`
	Document *sidecar.SupportLogBundleDocument `json:"document"`
}

// support.export's params: an item's entry, or a message's client_ref, or neither for the next bundle alone.
type urSupportExportParams struct {
	Network string `json:"network,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Sent    string `json:"sent,omitempty"`
}

// support.export's reply: the archive, which ur writes to its file.
type urSupportExportReply struct {
	Archive []byte `json:"archive"`
}

// Opens the daemon's ring under <state>/support-log, sets it as every hosted Sidecar's (settings is the one each
// starts with), records the daemon's start and registers support.logs and support.export. An ephemeral daemon keeps no
// ring and writes nothing. The answer records the daemon's stop, with why and how long it ran, and closes the ring: the
// daemon's last act.
func startUrSupportLog(daemon *sidecar.Daemon, stateDirectory string, settings *sidecar.SidecarSettings, ephemeral bool,
	autoSpawned bool, log sidecar.Logger) (func(reason sidecar.SupportLogStopReason), error) {
	if ephemeral {
		return func(reason sidecar.SupportLogStopReason) {}, nil
	}
	clock := settings.ClockOrReal()
	supportLog, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{
		Directory: sidecar.SupportLogDirectory(stateDirectory),
		Settings:  settings.Support,
		Clock:     clock,
		Log:       log,
	})
	if err != nil {
		// the daemon runs without one: the support log is never a reason to stop work (§28.14)
		log.Warningf("[ur]no support log: %s", err)
		return func(reason sidecar.SupportLogStopReason) {}, nil
	}
	settings.SupportLog = supportLog
	started := clock.Now()
	supportLog.Event(sidecar.SupportLogCodeDaemonStarted, sidecar.SupportLogFieldRelease(sidecar.Version), sidecar.SupportLogFieldAutoSpawned(autoSpawned))
	for _, method := range urSupportMethods(daemon, supportLog, settings.Support, clock) {
		if err := daemon.RegisterMethod(method); err != nil {
			supportLog.Close()
			return nil, err
		}
	}
	return func(reason sidecar.SupportLogStopReason) {
		supportLog.Event(sidecar.SupportLogCodeDaemonStopped, sidecar.SupportLogFieldStopReason(reason), sidecar.SupportLogFieldUptime(clock.Now().Sub(started)))
		supportLog.Close()
	}, nil
}

// Why the daemon stopped, from how Run returned: an error, the context a signal cancels, an auto-spawned daemon's idle
// exit, or a close.
func urSupportStopReason(ctx context.Context, err error, autoSpawned bool) sidecar.SupportLogStopReason {
	switch {
	case err != nil:
		return sidecar.SupportLogStopReasonFailed
	case ctx.Err() != nil:
		return sidecar.SupportLogStopReasonSignal
	case autoSpawned:
		return sidecar.SupportLogStopReasonIdle
	}
	return sidecar.SupportLogStopReasonClosed
}

// Whether the call's process has a harness process of a hosted network's runs among its ancestors. True too where the
// daemon cannot name the caller, the closed reading (record_disclose_ancestor.go).
func urSupportUnderHarness(ctx context.Context, daemon *sidecar.Daemon, call *sidecar.DaemonCall) bool {
	if call.Hello == nil || call.Hello.PeerPid <= 0 {
		return true
	}
	for _, hosted := range daemon.Sidecars() {
		if hosted.Sidecar.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
			return true
		}
	}
	return false
}

// What this ur says of itself in a bundle's header: its version; the Harness's and the gateway's once they run here.
func urSupportLogHost() *sidecar.SupportLogBundleHost {
	return &sidecar.SupportLogBundleHost{Version: sidecar.Version}
}

// The support methods over the daemon's ring.
func urSupportMethods(daemon *sidecar.Daemon, supportLog *sidecar.SupportLog, settings *sidecar.SupportSettings, clock sidecar.Clock) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodSupportExport,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urSupportExportParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				// an archive holds bundles and support's replies: the person's to read, never an agent's (§28.7)
				if urSupportUnderHarness(ctx, daemon, call) {
					return nil, errUrSupportUnderHarness
				}
				archive := &bytes.Buffer{}
				if params.Entry == "" && params.Sent == "" {
					if err := sidecar.SupportExportLog(supportLog, urSupportLogHost(), settings, clock, archive); err != nil {
						return nil, err
					}
					return &urSupportExportReply{Archive: archive.Bytes()}, nil
				}
				return urSupportExportConversation(ctx, daemon, params)
			},
		},
		{
			Name: urMethodSupportLogs,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urSupportLogsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if urSupportUnderHarness(ctx, daemon, call) {
					return nil, errUrSupportUnderHarness
				}
				if params.Sent != "" {
					// the support client keeps each sent message's bundle 7 days (§28.7)
					return urSupportSentBundle(ctx, daemon, call.Hello, params)
				}
				if params.Entry != "" {
					return urSupportFollowUpBundle(ctx, daemon, call.Hello, params)
				}
				bundle, err := supportLog.Bundle(&sidecar.SupportLogBundleArgs{Host: urSupportLogHost()})
				if err != nil {
					return nil, err
				}
				return &urSupportLogsReply{Manifest: bundle.Manifest, Document: bundle.Document}, nil
			},
		},
	}
}

// A sent message's bundle from the selected network, or from the device for an unqualified lookup.
func urSupportSentBundle(ctx context.Context, daemon *sidecar.Daemon, hello *sidecar.DaemonHello, params *urSupportLogsParams) (*urSupportLogsReply, error) {
	if params.Network != "" {
		networkId, err := daemon.ResolveNetwork(hello, params.Network)
		if err != nil {
			return nil, err
		}
		running, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &sidecar.DaemonNetworkError{Reason: "unknown"}
		}
		document, err := running.SupportSentBundleForNetwork(ctx, networkId, params.Sent)
		if sidecar.SupportRefusalOf(err) == sidecar.SupportRefusalNotFound {
			return nil, fmt.Errorf("no bundle sent with message %s is kept on this device", params.Sent)
		}
		if err != nil {
			return nil, err
		}
		if current, ok := daemon.SidecarForNetwork(networkId); !ok || current != running {
			return nil, sidecar.ErrSupportUnavailable
		}
		return &urSupportLogsReply{Document: document}, nil
	}
	for _, hosted := range daemon.Sidecars() {
		client, err := hosted.Sidecar.Support()
		if err != nil {
			continue
		}
		compressed, err := client.SentBundle(params.Sent)
		if err != nil {
			continue
		}
		document, err := sidecar.SupportLogBundleOpen(compressed, client.Settings().BundleDocumentMaxByteCount)
		if err != nil {
			return nil, err
		}
		return &urSupportLogsReply{Document: document}, nil
	}
	return nil, fmt.Errorf("no bundle sent with message %s is kept on this device", params.Sent)
}

// The bundle a follow-up on params.Entry would carry, from the selected network's support client, whose view says when
// the item began (AN-42).
func urSupportFollowUpBundle(ctx context.Context, daemon *sidecar.Daemon, hello *sidecar.DaemonHello, params *urSupportLogsParams) (*urSupportLogsReply, error) {
	networkId, err := daemon.ResolveNetwork(hello, params.Network)
	if err != nil {
		return nil, err
	}
	running, ok := daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, &sidecar.DaemonNetworkError{Reason: "unknown"}
	}
	client, err := running.Support()
	if err != nil {
		return nil, sidecar.ErrSupportUnavailable
	}
	bundle, err := client.FollowUpBundle(ctx, params.Entry)
	if err != nil {
		return nil, err
	}
	return &urSupportLogsReply{Manifest: bundle.Manifest, Document: bundle.Document}, nil
}

// An item's or a message's archive, from the hosted network's support client that holds it: the first whose answer is
// not not_found.
func urSupportExportConversation(ctx context.Context, daemon *sidecar.Daemon, params *urSupportExportParams) (*urSupportExportReply, error) {
	for _, hosted := range daemon.Sidecars() {
		client, err := hosted.Sidecar.Support()
		if err != nil {
			continue
		}
		archive := &bytes.Buffer{}
		err = client.Export(ctx, &sidecar.SupportExportArgs{Entry: params.Entry, ClientRef: params.Sent, Host: urSupportLogHost()}, archive)
		switch {
		case sidecar.SupportRefusalOf(err) == sidecar.SupportRefusalNotFound:
			continue
		case err != nil:
			return nil, err
		}
		return &urSupportExportReply{Archive: archive.Bytes()}, nil
	}
	return nil, errors.New("no item or message of that id is kept on this device")
}

// ur support export: the archive the daemon builds, written to a new file, never over one; the file goes again where
// the daemon refuses.
func runUrSupportExport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id := urOptionString(options, "<id>")
	params := &urSupportExportParams{Network: urOptionString(options, "--network")}
	name := "log"
	switch {
	case id == "":
	case strings.Trim(id, "0123456789") == "":
		params.Entry, name = id, id
	default:
		params.Sent, name = id, id
	}
	out := urOptionString(options, "--out")
	if out == "" {
		out = "urnetwork-support-" + name + ".zip"
	}
	file, err := createUrRecordOut(out)
	if err != nil {
		return err
	}
	reply := &urSupportExportReply{}
	if err := cli.callDaemon(ctx, urMethodSupportExport, params, false, reply); err != nil {
		file.Close()
		os.Remove(file.Name())
		return err
	}
	if err := writeUrRecordOut(file, reply.Archive); err != nil {
		return err
	}
	fmt.Fprintf(cli.stderr, "wrote %d bytes to %s; send it to URnetwork's support by any path you choose\n", len(reply.Archive), file.Name())
	return nil
}

// ur support: the logs and export forms here, the conversation's in cmd_support_conversation.go.
func runUrSupport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case options["export"] == true:
		return runUrSupportExport(ctx, cli, options)
	case options["logs"] == true:
		jsonOutput, _ := options.Bool("--json")
		params := &urSupportLogsParams{Network: urOptionString(options, "--network"), Sent: urOptionString(options, "--sent")}
		// a bundle goes to the person's terminal alone, so nothing is fetched where none is open
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
		reply := &urSupportLogsReply{}
		if err := cli.callDaemon(ctx, urMethodSupportLogs, params, false, reply); err != nil {
			return err
		}
		if jsonOutput {
			encoder := json.NewEncoder(tty)
			encoder.SetIndent("", "  ")
			return encoder.Encode(reply)
		}
		renderUrSupportLogs(tty, reply)
		return nil
	}
	return runUrSupportConversation(ctx, cli, options)
}

// A bundle as a person reads it: its header, then one line an event, oldest first.
func renderUrSupportLogs(out io.Writer, reply *urSupportLogsReply) {
	document := reply.Document
	if document == nil || document.Header == nil {
		fmt.Fprintln(out, "no bundle")
		return
	}
	header := document.Header
	at := func(seconds int64) string {
		if seconds == 0 {
			return "-"
		}
		return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
	}
	orNone := func(text string) string {
		if text == "" {
			return "-"
		}
		return text
	}
	fmt.Fprintf(out, "support log bundle: %d events, %s to %s, %d bytes compressed, registry %d\n",
		header.Events, at(header.First), at(header.Last), urSupportByteCount(reply.Manifest), header.Registry)
	fmt.Fprintf(out, "ur %s (%s), %s/%s, harness %s, gateway %s\n",
		orNone(header.Version), orNone(header.Channel), header.Os, header.Arch, orNone(header.HarnessVersion), orNone(header.GatewayVersion))
	if 0 < header.Omitted {
		fmt.Fprintf(out, "%d older events left out to fit the bundle's bound\n", header.Omitted)
	}
	fmt.Fprintln(out, "this is everything the bundle holds; it holds no text of yours, and no agent reads it")
	for _, event := range document.Events {
		names := make([]string, 0, len(event.Fields))
		for name := range event.Fields {
			names = append(names, name)
		}
		sort.Strings(names)
		fields := make([]string, 0, len(names))
		for _, name := range names {
			fields = append(fields, fmt.Sprintf("%s=%v", name, event.Fields[name]))
		}
		fmt.Fprintf(out, "%s  %-9s %s.%s  %s\n", at(event.T), event.Severity, event.Component, event.Code, strings.Join(fields, " "))
	}
}

// The manifest's byte count, 0 with none.
func urSupportByteCount(manifest *sidecar.SupportLogManifest) int64 {
	if manifest == nil {
		return 0
	}
	return manifest.ByteCount
}
