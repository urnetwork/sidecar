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
//	tls.names, tls.name_choices, tls.name_publish, tls.name_stop, tls.name_link, tls.name_check, tls.name_forget
//	                    the public names a person gives from an app (tls_names_answer.go)
//
// tls.publish answers the publish, or the approval its request waits on: `ur approve <id>` on an approval-capable
// device, then the same call again. A device that is no config writer answers not_config_writer for the rules and
// still publishes. A reply holds names, routes, invites, an expiry and a file's path, and never a key, a token, a
// grant's bytes or a certificate's bytes (I-7), but for the link of a publish for whoever has it, which is made to be
// given away: tls.publish and the names' methods answer it to the person alone, and tls.status never does.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The methods, beside those of tls_names_sign_in.go.
const (
	// ur bridge public-tls <host>:[<local ip>:]<local port>.
	DaemonMethodTlsPublish = "tls.publish"
	// ur bridge public-tls --stop <host>.
	DaemonMethodTlsUnpublish = "tls.unpublish"
	// ur bridge public-tls --status.
	DaemonMethodTlsStatus = "tls.status"
	// ur bridge public-tls --rules <host> --route ...: an endpoint's route table, the person's confirmed act.
	DaemonMethodTlsSetRoutes = "tls.set_routes"
	// ur bridge public-tls --rules <host> --invite ...: an endpoint's invite list, the person's confirmed act.
	DaemonMethodTlsSetInvites = "tls.set_invites"
)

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
	// The names that were open before ur started again and can't be opened yet, an app's too.
	Waiting []*DaemonTlsWaitingStatus `json:"waiting,omitempty"`
	// The certificates this device holds: ids, states and validity, public values only.
	Certificates []*DaemonTlsCertificateStatus `json:"certificates"`
	// "CT watch degraded" (D-TLS-8).
	CtWatchDegraded bool `json:"ct_watch_degraded"`
}

// A name that waits to open again.
type DaemonTlsWaitingStatus struct {
	// The whole name.
	ServerName string `json:"server_name"`
	// The port here.
	Port int `json:"port"`
	// A TlsNameWaits* id.
	Waits string `json:"waits"`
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
				expires := time.Duration(params.ExpiresMs) * time.Millisecond
				if longest := time.Duration(aclRequestMaxExpiryMs) * time.Millisecond; longest < expires && !personStartsKind(ctx, SidecarActionPublish) {
					// an agent's shell says nothing of its run, so what isn't known to be the person's is held as an agent's is
					return nil, fmt.Errorf("%w: only the person at this computer can publish a name for longer than %d days",
						ErrTlsPublishInvalid, int(longest/(24*time.Hour)))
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
						Expires:       expires,
						stays:         true,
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
				if errors.Is(err, ErrTlsPublishPublished) && call.Sidecar.tlsComponent().given.waitsFor(params.Host, params.Port) {
					return nil, fmt.Errorf("%w before ur started again, and it waits to open: ur bridge public-tls --status says why, and --stop ends it", err)
				}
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
				if names, err := call.Sidecar.givenNames(); err == nil {
					for _, name := range names.list().Names {
						if name.State == TlsNameWaiting {
							reply.Waiting = append(reply.Waiting, &DaemonTlsWaitingStatus{ServerName: name.Host, Port: name.Port, Waits: name.Waits})
						}
					}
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
				return call.Sidecar.setTlsSignIn(ctx, params, false)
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
				if err := call.Sidecar.endTlsCharges(params); err != nil {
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
