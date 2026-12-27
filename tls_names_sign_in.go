//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// Who may open a public name that this computer publishes, as another device of the person's reads and changes it
// (tls_names_answer.go) and as the daemon's methods do (daemon_tls.go).

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// The network's names with their grants and rules (BR5's state).
	DaemonMethodTlsSignInState = "tls.sign_in_state"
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
func tlsNameParts(name string) (string, int, error) {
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
	// tls.status's: how many visitors' sessions were served without the post-quantum key exchange, their software
	// lacking it, since the publish began (§13.7). A count alone, with nothing of a visitor.
	OlderTlsSessionCount uint64 `json:"older_tls_session_count,omitempty"`
}

// tls.sign_in_state's params.
type DaemonTlsSignInStateParams struct {
	Network string `json:"network,omitempty"`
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
		OlderTlsSessionCount:  result.OlderTlsSessionCount,
	}
	if !result.Expires.IsZero() {
		status.ExpiresMs = result.Expires.UnixMilli()
	}
	return status
}

// linked is whether another device of the person's asks it over a link that they opened, and not for this change.
func (self *Sidecar) setTlsSignIn(ctx context.Context, params *DaemonTlsSetSignInParams, linked bool) (*DaemonTlsSetSignInReply, error) {
	host, port, err := tlsNameParts(params.Name)
	if err != nil {
		return nil, err
	}
	result, err := self.RefileTls(ctx, &TlsRefileSettings{
		Host: host, Port: port, Audience: params.Audience, VisitorPays: params.VisitorPays, OpenRoutes: params.OpenRoutes,
		linked: linked,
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
}

// Notes that api ended the charges of the name params gives, whose grant it names in hex.
func (self *Sidecar) endTlsCharges(params *DaemonTlsChargesEndedParams) error {
	host, port, err := tlsNameParts(params.Name)
	if err != nil {
		return err
	}
	grantId, err := hex.DecodeString(params.GrantId)
	if err != nil || len(grantId) == 0 {
		return fmt.Errorf("%w: a grant id in hex", ErrTlsPublishInvalid)
	}
	return self.TlsChargesEnded(host, port, grantId)
}
