package mcpenclave

// The MCP enclave's image profile (DESIGN-MCP.md §51.7, §51.9; D-AG-7; AGENTS-HANDOFF.md item 11): what an agents'
// enclave that the broker names its network's MCP enclave (computeservice's compute_mcp_enclave) serves beside §7.10's
// remote Harness, assembled here for the enclave daemon:
//
//	name      mcp.<label>.<root>, the system label only this enclave registers (tls/443/mcp)
//	key       its TLS key, made in this process (tls.go), whose CSR goes to the CSR proxy
//	endpoint  `ur mcp` over streamable HTTP behind tokens audience-bound to https://mcp.<label>.<root> (endpoint.go),
//	          the attestation document beside it (attestation.go)
//	tls       TLS 1.3 under the key's certificate. Go's server takes an ECH split mode inner hello with no ECH keys
//	          and writes the acceptance confirmation, so the front's forwarded connection ends here
//
// On Cathedral as offered the attestation document says the room has none of its own. Safe for concurrent use once
// made.

import (
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"time"
)

// The scopes a token for the enclave may carry (DESIGN-MCP.md §51.4, D-AG-38).
var ProfileScopes = []string{"mcp:read", "mcp:fetch", "mcp:enclave"}

// What NewProfile builds on.
type ProfileArgs struct {
	NetworkId   string
	EnclaveId   string
	Incarnation uint64
	// The network's label and the user root: mcp.<label>.<root>.
	Label string
	Root  string
	// URnetwork's authorization server, which issues the enclave's tokens.
	AuthorizationServer string
	Verifier            TokenVerifier
	// `ur mcp`'s catalog server, over streamable HTTP.
	Mcp          http.Handler
	InlineCredit func(*Session, http.Handler) http.Handler
	// The room's SSH host key, which the attestation document states.
	SshHostKey []byte
	// The daemon's clock.
	Now func() time.Time
}

// The profile's parts.
type Profile struct {
	// mcp.<label>.<root>
	Name string
	// https://mcp.<label>.<root>
	Resource string
	TlsKey   *TlsKey
	Endpoint http.Handler
}

func NewProfile(args *ProfileArgs) (*Profile, error) {
	if args == nil || args.NetworkId == "" || args.EnclaveId == "" || args.Incarnation == 0 || args.Label == "" ||
		args.Root == "" || args.AuthorizationServer == "" || args.Verifier == nil || args.Mcp == nil || args.Now == nil {
		return nil, errors.New("mcp enclave profile: missing args")
	}
	key, err := NewTlsKey(nil)
	if err != nil {
		return nil, err
	}
	name := "mcp." + args.Label + "." + strings.TrimSuffix(args.Root, ".")
	resource := "https://" + name
	endpoint := NewEndpoint(&EndpointConfig{
		NetworkId:           args.NetworkId,
		Resource:            resource,
		AuthorizationServer: args.AuthorizationServer,
		Scopes:              ProfileScopes,
		Verifier:            args.Verifier,
		Evidence: &CathedralAttestation{
			NetworkId: args.NetworkId, EnclaveId: args.EnclaveId, Incarnation: args.Incarnation, TlsKey: key,
			SshHostKey: args.SshHostKey,
		},
		Mcp:          args.Mcp,
		InlineCredit: args.InlineCredit,
		Now:          args.Now,
	})
	return &Profile{Name: name, Resource: resource, TlsKey: key, Endpoint: endpoint}, nil
}

// The TLS front's config under certificate, which must carry the profile's key and name its name.
func (self *Profile) TlsConfig(chain [][]byte) (*tls.Config, error) {
	certificate, err := self.TlsKey.Certificate(chain, self.Name)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*certificate},
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}
