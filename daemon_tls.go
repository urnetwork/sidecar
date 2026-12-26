//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's control methods for §13.10's publish (TLS-M5-23) and sign-in at the TLS edge (owner decisions 811 to
// 813), what `ur bridge public-tls` sends and the sdk's remote backend calls for the apps' BR5. Each acts on the call's
// network through its Sidecar, so the gate, the probe, the front and the config writer are the same ones a tool's call
// and the apps' local backend reach (I-8; tls_publish.go, tls_publish_rules.go):
//
//	tls.publish         PublishTlsSignIn: the publish, with its sign-in, routes, visitors pay and invites; routes and
//	                    invites, the config repo's, only on a call the person confirmed, else refused whole
//	tls.unpublish       ur bridge public-tls --stop <host>
//	tls.status          ur bridge public-tls --status: this device's publishes, each with its grant's open routes and
//	                    visitors pay and the endpoint's routes, its certificates and its CT watch
//	tls.sign_in_state   TlsSignInState, read only: the network's names with their grants and rules
//	tls.set_routes      SetTlsRoutes: Confirm, the person's act alone (D-CORE-13)
//	tls.set_invites     SetTlsInvites: Confirm
//	tls.set_sign_in     RefileTls, BR5's re-file of this device's own publish with a new audience, open routes and
//	                    visitors-pay mode (QD-1867): Confirm; the approval its request waits on, or the publication
//	                    under its successor, and whether the endpoint's charges are to end at api (QD-1868)
//	tls.charges_ended   TlsChargesEnded: Confirm; the caller ended the endpoint's charges at api under that grant
//	tls.names, tls.name_choices, tls.name_publish, tls.name_stop, tls.name_link, tls.name_forget
//	                    the public names a person gives from an app (daemon_tls_names.go)
//
// tls.publish answers the publish, or the approval its request waits on: `ur approve <id>` on an approval-capable
// device, then the same call again. A device that is no config writer answers not_config_writer for the rules and
// still publishes. A reply holds names, routes, invites, an expiry and a file's path, and never a key, a token, a
// grant's bytes or a certificate's bytes (I-7), but for the link of a publish for whoever has it, which is made to be
// given away: tls.publish and the names' methods answer it to the person alone, and tls.status never does.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The methods.
const (
	// ur bridge public-tls <host>:[<local ip>:]<local port>.
	DaemonMethodTlsPublish = "tls.publish"
	// ur bridge public-tls --stop <host>.
	DaemonMethodTlsUnpublish = "tls.unpublish"
	// ur bridge public-tls --status.
	DaemonMethodTlsStatus = "tls.status"
	// The network's names with their grants and rules (BR5's state).
	DaemonMethodTlsSignInState = "tls.sign_in_state"
	// ur bridge public-tls --rules <host> --route ...: an endpoint's route table, the person's confirmed act.
	DaemonMethodTlsSetRoutes = "tls.set_routes"
	// ur bridge public-tls --rules <host> --invite ...: an endpoint's invite list, the person's confirmed act.
	DaemonMethodTlsSetInvites = "tls.set_invites"
	// BR5's SetSignIn: a re-file of this device's own publish, the person's confirmed act.
	DaemonMethodTlsSetSignIn = "tls.set_sign_in"
	// BR5's Off cutover's last step, once api ended the endpoint's charges.
	DaemonMethodTlsChargesEnded = "tls.charges_ended"
)

// tls.set_sign_in's params: a name this device publishes and the sign-in fields its re-file asks.
type DaemonTlsSetSignInParams struct {
	Network string `json:"network,omitempty"`
	// tls/<port>/<host>.
	Name     string `json:"name"`
	Audience string `json:"audience"`
	// off, ask or required; empty takes off.
	VisitorPays string `json:"visitor_pays,omitempty"`
	OpenRoutes  bool   `json:"open_routes,omitempty"`
}

// tls.set_sign_in's reply: the approval the re-file waits on, or the publication under its successor.
type DaemonTlsSetSignInReply struct {
	ApprovalId *Id                     `json:"approval_id,omitempty"`
	Publish    *DaemonTlsPublishStatus `json:"publish,omitempty"`
	// The publication's port at the edge.
	Port int `json:"port,omitempty"`
	// The re-file turned visitors' paying off and the caller is to end the endpoint's charges at api for each of the
	// publication's server names, then send tls.charges_ended.
	ChargesToEnd bool `json:"charges_to_end,omitempty"`
}

// tls.charges_ended's params: the name, and the grant api ended its charges under, in hex.
type DaemonTlsChargesEndedParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
	GrantId string `json:"grant_id"`
}

// The host and port of a tls/<port>/<host> name, or ErrTlsPublishInvalid.
func daemonTlsNameParts(name string) (string, int, error) {
	parsed, namespace, err := ParseSocketName(name)
	if err != nil || namespace != SocketNamespaceTls || parsed != name {
		return "", 0, fmt.Errorf("%w: a name is tls/<port>/<host>", ErrTlsPublishInvalid)
	}
	host := socketTlsHost(name)
	port, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "tls/"), "/"+host))
	if err != nil {
		return "", 0, fmt.Errorf("%w: a name is tls/<port>/<host>", ErrTlsPublishInvalid)
	}
	return host, port, nil
}

// tls.publish's params: §13.10's argument and flags.
type DaemonTlsPublishParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
	Host    string `json:"host"`
	// 0 takes 443.
	Port int `json:"port,omitempty"`
	// [<local ip>:]<local port>.
	Target string `json:"target"`
	// Empty takes members, or accounts with SignIn.
	Audience      string   `json:"audience,omitempty"`
	Tcp           bool     `json:"tcp,omitempty"`
	Alpn          []string `json:"alpn,omitempty"`
	ProxyProtocol bool     `json:"proxy_protocol,omitempty"`
	// --expires, in milliseconds from now. 0 takes the rule's default.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// --sign-in (owner decision 811).
	SignIn bool `json:"sign_in,omitempty"`
	// --route, the endpoint's whole table; absent leaves the table as the config holds it. Written only on a confirmed
	// call.
	Routes []TlsSignInRoute `json:"routes,omitempty"`
	// --visitors-pay: off, ask or required; empty takes off (owner decisions 812, 813).
	VisitorsPay string `json:"visitors_pay,omitempty"`
	// --invite, the endpoint's whole invite list; absent leaves it. Written only on a confirmed call.
	Invites []string `json:"invites,omitempty"`
}

// One publish as ur bridge public-tls prints it (§13.10 step 4).
type DaemonTlsPublishStatus struct {
	Name        string   `json:"name"`
	Url         string   `json:"url"`
	ServerNames []string `json:"server_names"`
	// The grant's id in hex, empty under a standing grant.
	GrantId string `json:"grant_id,omitempty"`
	// When the grant ends, in milliseconds since the epoch. 0 for a standing name.
	ExpiresMs int64  `json:"expires_ms,omitempty"`
	Audience  string `json:"audience"`
	AppMode   string `json:"app_mode"`
	// The grant's open_routes and visitors-pay mode as the publish asked them (owner decisions 811, 812).
	OpenRoutes  bool   `json:"open_routes,omitempty"`
	VisitorPays string `json:"visitor_pays,omitempty"`
	// The endpoint's route table as this device compiled it, "/" required where the table sets none, and how many
	// invites its list holds: tls.status's, where the audience signs visitors in.
	Routes      []TlsSignInRoute `json:"routes,omitempty"`
	InviteCount int              `json:"invite_count,omitempty"`
	// "passthrough: key on this device".
	Passthrough string `json:"passthrough"`
	// A raw link's client key and certificate: the file's path, never its bytes.
	ClientCertificateFile string `json:"client_certificate_file,omitempty"`
	// The target answered the probe.
	Serving bool `json:"serving"`
}

// tls.publish's reply: the publish, or the approval it waits on, and what became of the routes and invites it named.
type DaemonTlsPublishReply struct {
	Publish *DaemonTlsPublishStatus `json:"publish,omitempty"`
	// §5.4's gate is waiting on a person: ur approve <id> on an approval-capable device (§16.6), then the publish
	// again.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// saved, unchanged or not_config_writer (TlsSignInRulesSaved and its peers); absent where the call named no routes
	// or invites.
	Rules string `json:"rules,omitempty"`
	// As TlsSignInRulesResult's.
	RoleRefused bool `json:"role_refused,omitempty"`
	// Under audience link on http, the link that opens the name: a secret, answered to the person who publishes it, here
	// and in tls.names, and never in Publish, which tls.status answers to any program of the person's.
	Link string `json:"link,omitempty"`
}

// tls.sign_in_state's params.
type DaemonTlsSignInStateParams struct {
	Network string `json:"network,omitempty"`
}

// tls.set_routes's params: an endpoint and its whole route table.
type DaemonTlsSetRoutesParams struct {
	Network string `json:"network,omitempty"`
	// tls/<port>/<host>.
	Name   string           `json:"name"`
	Routes []TlsSignInRoute `json:"routes"`
}

// tls.set_invites's params: an endpoint and its whole invite list.
type DaemonTlsSetInvitesParams struct {
	Network string `json:"network,omitempty"`
	// tls/<port>/<host>.
	Name    string   `json:"name"`
	Invites []string `json:"invites"`
}

// tls.unpublish's params.
type DaemonTlsUnpublishParams struct {
	Network string `json:"network,omitempty"`
	Host    string `json:"host"`
	Port    int    `json:"port,omitempty"`
}

// tls.unpublish's reply.
type DaemonTlsUnpublishReply struct {
	// False when this device published no such name.
	Unpublished bool `json:"unpublished"`
}

// tls.status's params.
type DaemonTlsStatusParams struct {
	Network string `json:"network,omitempty"`
}

// tls.status's reply: this device's publishes on the network, its certificates and its CT watch.
type DaemonTlsStatusReply struct {
	Publishes []*DaemonTlsPublishStatus `json:"publishes"`
	// The certificates this device holds: ids, states and validity, public values only.
	Certificates []*DaemonTlsCertificateStatus `json:"certificates"`
	// "CT watch degraded" (D-TLS-8).
	CtWatchDegraded bool `json:"ct_watch_degraded"`
}

// One certificate this device holds.
type DaemonTlsCertificateStatus struct {
	CertId Id `json:"cert_id"`
	// Empty for the network's own certificate.
	CustomHost string `json:"custom_host,omitempty"`
	State      string `json:"state"`
	// In milliseconds since the epoch.
	NotAfterMs int64 `json:"not_after_ms"`
	// It answers handshakes now.
	Presented bool `json:"presented"`
}

// A publish as the daemon answers it.
func newDaemonTlsPublishStatus(result *TlsPublishResult) *DaemonTlsPublishStatus {
	status := &DaemonTlsPublishStatus{
		Name:                  result.Name,
		Url:                   result.Url,
		ServerNames:           result.ServerNames,
		GrantId:               hex.EncodeToString(result.GrantId),
		Audience:              result.Audience,
		AppMode:               result.AppMode,
		OpenRoutes:            result.OpenRoutes,
		VisitorPays:           result.VisitorPays,
		Passthrough:           result.Passthrough,
		ClientCertificateFile: result.ClientCertificateFile,
		Serving:               result.Serving,
	}
	if !result.Expires.IsZero() {
		status.ExpiresMs = result.Expires.UnixMilli()
	}
	return status
}

// A publish as tls.status answers it: with the endpoint's routes and invite count from local, the tls block this device
// compiled, where its audience signs visitors in on http, so routes mean something.
func newDaemonTlsPublishStatusWithRules(result *TlsPublishResult, local *AclLocalPolicy) *DaemonTlsPublishStatus {
	status := newDaemonTlsPublishStatus(result)
	audience, known := tlsPublishAudienceOf(result.Audience)
	if !known || !tlsPublishAudienceSignsIn(audience) || result.AppMode != TlsPublishAppModeHttp {
		return status
	}
	rules := local.TlsEndpointRules(result.Name)
	status.Routes = TlsSignInRoutesOf(rules.Routes)
	status.InviteCount = len(rules.Invites)
	return status
}

// The sign-in backend of a call's Sidecar.
func daemonTlsSignInBackend(call *DaemonCall) tlsSignInBackend {
	return &sidecarTlsSignInBackend{sidecar: call.Sidecar}
}

// The origin a call's own-resource filing runs from: a person's confirmation where the ur that sent it had one.
func daemonTlsOrigin(call *DaemonCall) SidecarActOrigin {
	if call.Confirmed {
		return SidecarActConfirmed
	}
	return SidecarActUnconfirmed
}

// The daemon's tls methods, which the daemon's composition registers with RegisterMethod.
func DaemonTlsMethods() []*DaemonMethod {
	return append(daemonTlsMethods(daemonTlsSignInBackend), daemonTlsNamesMethods()...)
}

// The tls methods, the sign-in rules read and written through signIn's backend for the call: the call's Sidecar's,
// or a test's.
func daemonTlsMethods(signIn func(call *DaemonCall) tlsSignInBackend) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTlsPublish,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsPublishParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				settings := &TlsSignInPublishSettings{
					Publish: &TlsPublishSettings{
						Host:          params.Host,
						Port:          params.Port,
						Target:        params.Target,
						Audience:      params.Audience,
						SignIn:        params.SignIn,
						VisitorPays:   params.VisitorsPay,
						Tcp:           params.Tcp,
						Alpn:          params.Alpn,
						ProxyProtocol: params.ProxyProtocol,
						Expires:       time.Duration(params.ExpiresMs) * time.Millisecond,
					},
					Routes:  params.Routes,
					Invites: params.Invites,
					// the routes and invites, the config repo's, only on a call the person confirmed (D-CORE-13); the
					// publish itself is the gate's to approve, whoever sends it (I-8)
					Origin: daemonTlsOrigin(call),
				}
				// a Sidecar that runs no tls component answers that first, saving no rule, whatever the call asks
				publish, err := call.Sidecar.tlsSignInPublish()
				if err != nil {
					return nil, err
				}
				result, err := tlsPublishSignIn(ctx, signIn(call), publish, settings)
				if err != nil {
					return nil, err
				}
				reply := &DaemonTlsPublishReply{ApprovalId: result.ApprovalId, Rules: result.Rules, RoleRefused: result.RoleRefused}
				if result.Publish != nil {
					reply.Publish = newDaemonTlsPublishStatus(result.Publish)
					if publisher, err := call.Sidecar.tlsPublisher(); err == nil {
						reply.Link = publisher.linkOf(result.Publish.Name)
					}
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodTlsUnpublish,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsUnpublishParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				err := call.Sidecar.UnpublishTls(ctx, params.Host, params.Port, daemonTlsOrigin(call))
				if errors.Is(err, ErrTlsPublishAbsent) {
					return &DaemonTlsUnpublishReply{}, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonTlsUnpublishReply{Unpublished: true}, nil
			},
		},
		{
			Name:    DaemonMethodTlsStatus,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsStatusParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				reply := &DaemonTlsStatusReply{
					Publishes:       []*DaemonTlsPublishStatus{},
					Certificates:    []*DaemonTlsCertificateStatus{},
					CtWatchDegraded: call.Sidecar.Status().CtWatchDegraded,
				}
				local := signIn(call).local()
				for _, publish := range call.Sidecar.TlsPublishes() {
					reply.Publishes = append(reply.Publishes, newDaemonTlsPublishStatusWithRules(publish, local))
				}
				for _, certificate := range call.Sidecar.TlsCertificates() {
					reply.Certificates = append(reply.Certificates, &DaemonTlsCertificateStatus{
						CertId:     certificate.CertId,
						CustomHost: certificate.CustomHost,
						State:      string(certificate.State),
						NotAfterMs: certificate.NotAfter.UnixMilli(),
						Presented:  certificate.Presented,
					})
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodTlsSignInState,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsSignInStateParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				return tlsSignInStateOf(signIn(call))
			},
		},
		{
			Name:    DaemonMethodTlsSetRoutes,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsSetRoutesParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				return tlsSetSignInRoutes(ctx, signIn(call), params.Name, params.Routes, daemonTlsOrigin(call))
			},
		},
		{
			Name:    DaemonMethodTlsSetInvites,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsSetInvitesParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				return tlsSetSignInInvites(ctx, signIn(call), params.Name, params.Invites, daemonTlsOrigin(call))
			},
		},
		{
			Name:    DaemonMethodTlsSetSignIn,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsSetSignInParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				host, port, err := daemonTlsNameParts(params.Name)
				if err != nil {
					return nil, err
				}
				result, err := call.Sidecar.RefileTls(ctx, &TlsRefileSettings{
					Host: host, Port: port, Audience: params.Audience, VisitorPays: params.VisitorPays, OpenRoutes: params.OpenRoutes,
					linked: call.linked,
				})
				pending := &ApprovalPendingError{}
				if errors.As(err, &pending) {
					approvalId := pending.ApprovalId
					return &DaemonTlsSetSignInReply{ApprovalId: &approvalId}, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonTlsSetSignInReply{
					Publish: newDaemonTlsPublishStatus(result.Publish), Port: result.Port, ChargesToEnd: result.ChargesToEnd,
				}, nil
			},
		},
		{
			Name:    DaemonMethodTlsChargesEnded,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonTlsChargesEndedParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				host, port, err := daemonTlsNameParts(params.Name)
				if err != nil {
					return nil, err
				}
				grantId, err := hex.DecodeString(params.GrantId)
				if err != nil || len(grantId) == 0 {
					return nil, fmt.Errorf("%w: a grant id in hex", ErrTlsPublishInvalid)
				}
				if err := call.Sidecar.TlsChargesEnded(host, port, grantId); err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
	}
}

// Registers the tls methods on this daemon.
func (self *Daemon) RegisterTlsMethods() error {
	for _, method := range DaemonTlsMethods() {
		if err := self.RegisterMethod(method); err != nil {
			return err
		}
	}
	return nil
}
