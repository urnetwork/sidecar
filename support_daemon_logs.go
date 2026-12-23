//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The support log's control methods (DESIGN-COMPUTE §28.7), as ur daemon serves them to ur support logs, ur support
// export and the apps: the bundle a message would carry or a sent one did, and one archive of an item, a message or the
// next bundle. A bundle is the person's to read and never an agent's (I-7), so every method refuses a caller with a
// harness process among its ancestors, and one the daemon cannot name.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// The support log's control methods.
const (
	DaemonMethodSupportLogs   = "support.logs"
	DaemonMethodSupportExport = "support.export"
)

// What support.logs refuses to a caller under a harness: a bundle is the person's to read, never an agent's (§28.7).
var ErrDaemonSupportUnderHarness = errors.New("the support log's bundle is shown to a person at a terminal, never under a harness (§28.7)")

// support.logs' params.
type DaemonSupportLogsParams struct {
	Network string `json:"network,omitempty"`
	// the client_ref of the sent message whose bundle to show, empty for the next message's
	Sent string `json:"sent,omitempty"`
	// the item a follow-up continues, whose bundle to show, empty for a new message's
	Entry string `json:"entry,omitempty"`
}

// support.logs' reply: the bundle's manifest and its document, which ur renders.
type DaemonSupportLogsReply struct {
	Manifest *SupportLogManifest       `json:"manifest"`
	Document *SupportLogBundleDocument `json:"document"`
}

// support.export's params: an item's entry, or a message's client_ref, or neither for the next bundle alone.
type DaemonSupportExportParams struct {
	Network string `json:"network,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Sent    string `json:"sent,omitempty"`
}

// support.export's reply: the archive, which ur writes to its file.
type DaemonSupportExportReply struct {
	Archive []byte `json:"archive"`
}

// Whether the call's process has a harness process of a hosted network's runs among its ancestors. True too where the
// daemon cannot name the caller, the closed reading (record_disclose_ancestor.go).
func DaemonSupportUnderHarness(ctx context.Context, daemon *Daemon, call *DaemonCall) bool {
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
func daemonSupportLogHost() *SupportLogBundleHost {
	return &SupportLogBundleHost{Version: Version}
}

// The support log's methods over the daemon's ring.
func DaemonSupportLogMethods(daemon *Daemon, supportLog *SupportLog, settings *SupportSettings, clock Clock) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name: DaemonMethodSupportExport,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonSupportExportParams{}
				if err := decodeDaemonSupportParams(call, params); err != nil {
					return nil, err
				}
				// an archive holds bundles and support's replies: the person's to read, never an agent's (§28.7)
				if DaemonSupportUnderHarness(ctx, daemon, call) {
					return nil, ErrDaemonSupportUnderHarness
				}
				archive := &bytes.Buffer{}
				if params.Entry == "" && params.Sent == "" {
					if err := SupportExportLog(supportLog, daemonSupportLogHost(), settings, clock, archive); err != nil {
						return nil, err
					}
					return &DaemonSupportExportReply{Archive: archive.Bytes()}, nil
				}
				return daemonSupportExportConversation(ctx, daemon, params)
			},
		},
		{
			Name: DaemonMethodSupportLogs,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonSupportLogsParams{}
				if err := decodeDaemonSupportParams(call, params); err != nil {
					return nil, err
				}
				if DaemonSupportUnderHarness(ctx, daemon, call) {
					return nil, ErrDaemonSupportUnderHarness
				}
				if params.Sent != "" {
					// the support client keeps each sent message's bundle 7 days (§28.7)
					return daemonSupportSentBundle(ctx, daemon, call.Hello, params)
				}
				if params.Entry != "" {
					return daemonSupportFollowUpBundle(ctx, daemon, call.Hello, params)
				}
				bundle, err := supportLog.Bundle(&SupportLogBundleArgs{Host: daemonSupportLogHost()})
				if err != nil {
					return nil, err
				}
				return &DaemonSupportLogsReply{Manifest: bundle.Manifest, Document: bundle.Document}, nil
			},
		},
	}
}

// A sent message's bundle from the selected network, or from the device for an unqualified lookup.
func daemonSupportSentBundle(ctx context.Context, daemon *Daemon, hello *DaemonHello, params *DaemonSupportLogsParams) (*DaemonSupportLogsReply, error) {
	if params.Network != "" {
		networkId, err := daemon.ResolveNetwork(hello, params.Network)
		if err != nil {
			return nil, err
		}
		running, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown"}
		}
		document, err := running.SupportSentBundleForNetwork(ctx, networkId, params.Sent)
		if SupportRefusalOf(err) == SupportRefusalNotFound {
			return nil, fmt.Errorf("no bundle sent with message %s is kept on this device", params.Sent)
		}
		if err != nil {
			return nil, err
		}
		if current, ok := daemon.SidecarForNetwork(networkId); !ok || current != running {
			return nil, ErrSupportUnavailable
		}
		return &DaemonSupportLogsReply{Document: document}, nil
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
		document, err := SupportLogBundleOpen(compressed, client.Settings().BundleDocumentMaxByteCount)
		if err != nil {
			return nil, err
		}
		return &DaemonSupportLogsReply{Document: document}, nil
	}
	return nil, fmt.Errorf("no bundle sent with message %s is kept on this device", params.Sent)
}

// The bundle a follow-up on params.Entry would carry, from the selected network's support client, whose view says when
// the item began (AN-42).
func daemonSupportFollowUpBundle(ctx context.Context, daemon *Daemon, hello *DaemonHello, params *DaemonSupportLogsParams) (*DaemonSupportLogsReply, error) {
	networkId, err := daemon.ResolveNetwork(hello, params.Network)
	if err != nil {
		return nil, err
	}
	running, ok := daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, &DaemonNetworkError{Reason: "unknown"}
	}
	client, err := running.Support()
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	bundle, err := client.FollowUpBundle(ctx, params.Entry)
	if err != nil {
		return nil, err
	}
	return &DaemonSupportLogsReply{Manifest: bundle.Manifest, Document: bundle.Document}, nil
}

// An item's or a message's archive, from the hosted network's support client that holds it: the first whose answer is
// not not_found.
func daemonSupportExportConversation(ctx context.Context, daemon *Daemon, params *DaemonSupportExportParams) (*DaemonSupportExportReply, error) {
	for _, hosted := range daemon.Sidecars() {
		client, err := hosted.Sidecar.Support()
		if err != nil {
			continue
		}
		archive := &bytes.Buffer{}
		err = client.Export(ctx, &SupportExportArgs{Entry: params.Entry, ClientRef: params.Sent, Host: daemonSupportLogHost()}, archive)
		switch {
		case SupportRefusalOf(err) == SupportRefusalNotFound:
			continue
		case err != nil:
			return nil, err
		}
		return &DaemonSupportExportReply{Archive: archive.Bytes()}, nil
	}
	return nil, errors.New("no item or message of that id is kept on this device")
}
