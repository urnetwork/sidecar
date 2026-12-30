//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.5's tls tools (TLS-M5-23; §13.10, D-TLS-5, D-TLS-13, D-MCP-17, I-7, I-8): tls_publish at O and tls_unpublish at
// W, each acting through the call's network as `ur bridge public-tls` does (sidecar.Sidecar's PublishTls and
// UnpublishTls), so a tool's publish passes the same checks, the same §5.4 gate and the same target probe.
//
//   - tls_publish(host, port?, local_port, audience?, expires?, app_mode?, alpn?, visitors_pay?) publishes
//     127.0.0.1:<local_port> on <host> of this network. The action is the daemon's own: its CanonicalAction of kind
//     publish is built from the checked arguments, never from the agent's words, and the call's run is what a decision
//     binds. With no active approved grant the result is approval_pending with the approval's id, and the same call
//     after a person approves publishes. In a tainted run the gate takes harness evidence only where the rule names it
//     (owner decision 142), which is the gate's to judge, not this tool's.
//   - tls_unpublish(host, port?) ends this device's publish of the name and revokes the grant its approval activated,
//     the subject's own filing.
//
// A tool publishes only a port on 127.0.0.1: another local address is a person's to name in their own terminal. No
// result holds a key, a token or a certificate's bytes (I-7): a raw link's client key is a file whose path the result
// names.
//
// Sign-in at the TLS edge (owner decisions 811 to 813): tls_publish takes the audiences accounts and invited and
// visitors_pay, off, ask or required, which the publish's action carries. It never writes an endpoint's route table or
// invite list, which are the network's config and the person's to set (D-CORE-13; `ur bridge public-tls --route` and
// `--invite`, the apps' BR5): it takes no routes or invites argument, the framework refusing any argument a tool does
// not declare, and its publish asks no open_routes, so the front serves every route required. Its result says so
// under an audience that signs visitors in.

package mcp

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
)

// What the tls tools act through: *sidecar.Sidecar, or a test's. Safe for concurrent use.
type mcpTlsPublisher interface {
	PublishTls(ctx context.Context, settings *sidecar.TlsPublishSettings) (*sidecar.TlsPublishResult, error)
	UnpublishTls(ctx context.Context, host string, port int, origin sidecar.SidecarActOrigin) error
}

// The tools' refusals, each constant.
var (
	errMcpTlsArguments = NewMcpError(McpCodeInvalidArguments,
		"tls_publish takes a host label or @, a port of 443, 8443, 8883 or 5671, a local_port from 1 to 65535, an audience of members, members-device, link, public, accounts or invited, an app_mode of http or raw, raw only with public or link, and visitors_pay off, ask or required, other than off only on http under members, members-device, accounts or invited", false)
	errMcpTlsExpires     = NewMcpError(McpCodeInvalidArguments, "expires is an RFC 3339 time", false)
	errMcpTlsHostTaken   = NewMcpError(McpCodeRefused, "that host is a client's name or the system's: choose another", false)
	errMcpTlsUnavailable = NewMcpError(McpCodeUnavailable, "this daemon cannot publish for tools now: run ur status in your own terminal", false)
	errMcpTlsHeld        = NewMcpError(McpCodeRefused, "no grant covers this publish, and no approval of it could be spent", false)
	errMcpTlsTarget      = NewMcpError(McpCodeRefused, "that local port is not one a publish may reach", false)
	errMcpTlsNoInternet  = NewMcpError(McpCodeFailedPrecondition, "this cloud computer has no internet access, and a public name needs it: the person turns it on", false)
	errMcpTlsPublished   = NewMcpError(McpCodeFailedPrecondition, "this daemon already publishes that name: tls_unpublish it first", false)
)

// What tls_publish's result says of the routes under an audience that signs visitors in: they are the person's.
const mcpTlsRoutesPersons = "every route requires sign-in: an endpoint's routes and invites are the person's to set, with ur bridge public-tls --route and --invite in their own terminal or in the app"

// tls_publish's arguments.
type mcpTlsPublishIn struct {
	// a label, or @ for the network's own name
	Host string `json:"host"`
	// 443, 8443, 8883 or 5671; 443 when absent
	Port int `json:"port,omitempty"`
	// the port on 127.0.0.1 to publish
	LocalPort int    `json:"local_port"`
	Audience  string `json:"audience,omitempty" jsonschema:"who may open it: members (when absent), members-device, link, public, accounts or invited"`
	// RFC 3339; the rule's default when absent
	Expires string `json:"expires,omitempty"`
	// http or raw; http when absent
	AppMode string `json:"app_mode,omitempty"`
	// the ALPN ids served
	Alpn []string `json:"alpn,omitempty"`
	// off, ask or required: who pays for a signed-in visitor's bytes; off when absent
	VisitorsPay string `json:"visitors_pay,omitempty"`
}

// tls_publish's data.
type mcpTlsPublishOut struct {
	// published, or approval_pending with approval_id.
	Status     string `json:"status"`
	ApprovalId string `json:"approval_id,omitempty"`
	Url        string `json:"url,omitempty"`
	// The grant's id, hex, where the approval activated one.
	GrantId string `json:"grant_id,omitempty"`
	// A raw link's client key and certificate: the file's path.
	CertFile string `json:"cert_file,omitempty"`
	// RFC 3339; absent for a standing name.
	Expires  string `json:"expires,omitempty"`
	Audience string `json:"audience,omitempty"`
	// off, ask or required, under an audience that signs visitors in.
	VisitorPays string `json:"visitor_pays,omitempty"`
	// Under an audience that signs visitors in: that every route requires sign-in, and the routes are the person's.
	Routes string `json:"routes,omitempty"`
	// "passthrough: key on this device".
	Passthrough string `json:"passthrough,omitempty"`
	// The local port answered the probe.
	Serving bool `json:"serving"`
}

// tls_unpublish's arguments.
type mcpTlsUnpublishIn struct {
	Host string `json:"host"`
	// 443 when absent
	Port int `json:"port,omitempty"`
}

// tls_unpublish's data: unpublished, or not_published when there was nothing to end.
type mcpTlsUnpublishOut struct {
	Status string `json:"status"`
}

func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		addTlsTools(catalog, server.clock.Now)
	})
}

// A publish's error as a tool answers it: by its constant text, never a name or a path (I-13).
func mcpTlsError(err error) error {
	switch {
	case errors.Is(err, sidecar.ErrTlsPublishInvalid):
		return errMcpTlsArguments
	case errors.Is(err, sidecar.ErrTlsPublishHostTaken):
		return errMcpTlsHostTaken
	case errors.Is(err, sidecar.ErrTlsPublishNoInternet):
		return errMcpTlsNoInternet
	case errors.Is(err, sidecar.ErrTlsProbeRefused):
		return errMcpTlsTarget
	case errors.Is(err, sidecar.ErrTlsPublishPublished):
		return errMcpTlsPublished
	case errors.Is(err, sidecar.ErrTlsPublishUnavailable), errors.Is(err, sidecar.ErrTlsComponentAbsent),
		errors.Is(err, sidecar.ErrTlsCertsOffline), errors.Is(err, sidecar.ErrTlsCertsUnconfigured):
		return errMcpTlsUnavailable
	case errors.Is(err, sidecar.ErrSidecarGateDenied), errors.Is(err, sidecar.ErrAclGrantFile):
		return errMcpTlsHeld
	}
	// one of no class here is told as any tool's is (mcpWireError)
	return err
}

// Registers the two tls tools on catalog. now reads the time an expires is measured from.
func addTlsTools(catalog *McpCatalog, now func() time.Time) {
	AddTool(catalog, &McpToolSpec[mcpTlsPublishIn]{
		Name:        "tls_publish",
		Tier:        McpTierOutward,
		Description: "Publishes a port on 127.0.0.1 at a host name of this network over TLS that ends on this device; outward, so it waits for a person's approval unless a grant covers it.",
		Access:      func(call *McpCall, in *mcpTlsPublishIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpTlsPublishIn, result *McpResult) (*mcpTlsPublishOut, error) {
		if in.LocalPort < 1 || 65535 < in.LocalPort {
			return nil, errMcpTlsArguments
		}
		settings := &sidecar.TlsPublishSettings{
			Host:     in.Host,
			Port:     in.Port,
			Target:   "127.0.0.1:" + strconv.Itoa(in.LocalPort),
			Audience: in.Audience,
			// no open_routes: the routes are the person's (D-CORE-13), so the front serves every route required
			VisitorPays: in.VisitorsPay,
			Alpn:        in.Alpn,
			AskedRisk:   sidecar.SidecarRiskNormal,
		}
		switch in.VisitorsPay {
		case "", sidecar.TlsPublishVisitorPaysOff, sidecar.TlsPublishVisitorPaysAsk, sidecar.TlsPublishVisitorPaysRequired:
		default:
			return nil, errMcpTlsArguments
		}
		switch in.AppMode {
		case "", sidecar.TlsPublishAppModeHttp:
		case sidecar.TlsPublishAppModeRaw:
			settings.Tcp = true
		default:
			return nil, errMcpTlsArguments
		}
		if in.Expires != "" {
			expires, err := call.timeZone().Parse(in.Expires, true)
			if err != nil || !now().Before(expires) {
				return nil, errMcpTlsExpires
			}
			// the end as the agent named it, so the same call made again after a person approves asks the same end and
			// spends the decision, where a time from now would ask a later one each call
			settings.ExpiresAt = expires
		}
		publisher, ok := call.Network.(mcpTlsPublisher)
		if !ok {
			return nil, errMcpTlsUnavailable
		}
		// the decision binds this call's run and its session's agent (owner decision 470)
		runId := call.RunId
		settings.RunId = &runId
		settings.AgentId = mcpCallAgentId(call)
		result.SetSource("tls:publish")
		published, err := publisher.PublishTls(ctx, settings)
		var pending *sidecar.ApprovalPendingError
		if errors.As(err, &pending) {
			return &mcpTlsPublishOut{Status: "approval_pending", ApprovalId: pending.ApprovalId.String()}, nil
		}
		if err != nil {
			return nil, mcpTlsError(err)
		}
		out := &mcpTlsPublishOut{
			Status:      "published",
			Url:         published.Url,
			GrantId:     hex.EncodeToString(published.GrantId),
			CertFile:    published.ClientCertificateFile,
			Audience:    published.Audience,
			Passthrough: published.Passthrough,
			Serving:     published.Serving,
		}
		if !published.Expires.IsZero() {
			out.Expires = call.timeZone().TimeText(published.Expires)
		}
		switch published.Audience {
		case sidecar.TlsPublishAudienceMembers, sidecar.TlsPublishAudienceMembersDevice, sidecar.TlsPublishAudienceAccounts, sidecar.TlsPublishAudienceInvited:
			if published.AppMode == sidecar.TlsPublishAppModeHttp {
				out.VisitorPays = published.VisitorPays
				out.Routes = mcpTlsRoutesPersons
			}
		}
		return out, nil
	})

	AddTool(catalog, &McpToolSpec[mcpTlsUnpublishIn]{
		Name:        "tls_unpublish",
		Tier:        McpTierWrite,
		Description: "Ends this device's publish of a host name and revokes the grant its approval activated.",
		Access:      func(call *McpCall, in *mcpTlsUnpublishIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpTlsUnpublishIn, result *McpResult) (*mcpTlsUnpublishOut, error) {
		publisher, ok := call.Network.(mcpTlsPublisher)
		if !ok {
			return nil, errMcpTlsUnavailable
		}
		result.SetSource("tls:unpublish")
		err := publisher.UnpublishTls(ctx, in.Host, in.Port, sidecar.SidecarActMcp)
		if errors.Is(err, sidecar.ErrTlsPublishAbsent) {
			return &mcpTlsUnpublishOut{Status: "not_published"}, nil
		}
		if err != nil {
			return nil, mcpTlsError(err)
		}
		return &mcpTlsUnpublishOut{Status: "unpublished"}, nil
	})
}
