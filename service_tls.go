// TLS toward URnetwork's own services (§6.9; owner decision 821's answer 4; D-PROTO-29). A sidecar's and an edge's
// TLS to api, auth, evs, gkm, sockets, dns and the compute hosts offers TLS 1.3 and X25519MLKEM768 alone, and accepts
// only a certificate chain whose every key is RSA of 2,048 bits or more, or ECDSA P-384 or P-521. A host or a
// middlebox without the group, or a chain with a weaker key (a P-256 certificate authority's among them), gets no
// connection, reported as UNAVAILABLE with the reason (ErrServiceTlsUnavailable). There is no off switch for these
// clients: the settings name the groups, and validate refuses any but the post-quantum one. Hosts that are not
// URnetwork's keep the platform's own rules, and never pass through here.
//
// connect's platform transports, the TLS of each platform client's connections, have the one switch,
// ServiceKeyExchangeSettings.PlatformTransports (question sig-plan-chrome-hello; the user's decision of 2026-12-08,
// which builds both modes until the owner answers). ChromeHello, the default, leaves them as connect has them: Chrome's
// hello, which offers the older groups beside X25519MLKEM768, so a censor sees a browser. PostQuantum gives them this
// rule through the TLS settings they already have (service_tls_connect.go), and connect then sends Go's hello with
// the groups alone. The owner's answer is the one line of DefaultServiceKeyExchangeSettings that names the mode.

package sidecar

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
)

// The smallest RSA key a service's chain may hold (§6.9).
const serviceTlsMinRsaBitCount = 2048

// What a connection to a URnetwork service that the rule refuses reports: UNAVAILABLE, with the reason wrapped.
var ErrServiceTlsUnavailable = errors.New("UNAVAILABLE: the URnetwork service's TLS is not post-quantum with an RSA or P-384 chain")

// How connect's platform transports, the TLS of each platform client's connections, key their exchange: the switch of
// question sig-plan-chrome-hello.
type ServicePlatformTransports string

const (
	// Chrome's hello, exactly as connect sends it (connect/net_tls_hello.go): X25519MLKEM768 with the older groups
	// beside it, and any certificate chain the platform's roots verify. The h3 carriers keep Go's own hello. The
	// default until the owner answers question sig-plan-chrome-hello.
	ServicePlatformTransportsChromeHello ServicePlatformTransports = "chrome_hello"
	// §6.9's rule, Groups alone over TLS 1.3 and a chain of strong keys, through the TLS settings the transports
	// already have, on which connect sends Go's hello in place of Chrome's. A platform host or a middlebox without
	// the group, or with a weaker chain, gets no connection.
	ServicePlatformTransportsPostQuantum ServicePlatformTransports = "post_quantum"
)

// The key-exchange groups a sidecar's TLS to URnetwork's services offers and accepts (§6.9), and the switch of
// connect's platform transports. Each group must be X25519MLKEM768: the field names the group so a later one can join
// it, and offers no way to turn the rule off for the service clients.
type ServiceKeyExchangeSettings struct {
	Groups []tls.CurveID
	// How connect's platform transports hold the rule (service_tls_connect.go): a generation's client and an egress
	// window's, an edge's clients, through the client strategy's dials and the platform's h3 carriers.
	PlatformTransports ServicePlatformTransports
}

// X25519MLKEM768 alone, and connect's platform transports on Chrome's hello. A fresh value each call.
func DefaultServiceKeyExchangeSettings() *ServiceKeyExchangeSettings {
	return &ServiceKeyExchangeSettings{
		Groups: []tls.CurveID{tls.X25519MLKEM768},
		// the owner's answer to question sig-plan-chrome-hello is this line: ServicePlatformTransportsPostQuantum
		// turns the rule on for the platform transports of every sidecar and edge
		PlatformTransports: ServicePlatformTransportsChromeHello,
	}
}

// The groups §6.9 admits between URnetwork's own ends.
func isServiceKeyExchangeGroup(group tls.CurveID) bool {
	return group == tls.X25519MLKEM768
}

// Refuses settings that name no group, a group §6.9 does not admit or one twice, so the rule has no off switch, and
// settings that name no mode, or an unknown one, for connect's platform transports.
func (self *ServiceKeyExchangeSettings) validate() error {
	if self == nil || len(self.Groups) == 0 {
		return fmt.Errorf("%w: ServiceKeyExchange names no group", errInvalidSettings)
	}
	for i, group := range self.Groups {
		if !isServiceKeyExchangeGroup(group) {
			return fmt.Errorf("%w: ServiceKeyExchange names a group other than X25519MLKEM768", errInvalidSettings)
		}
		if slices.Contains(self.Groups[:i], group) {
			return fmt.Errorf("%w: ServiceKeyExchange names a group twice", errInvalidSettings)
		}
	}
	switch self.PlatformTransports {
	case ServicePlatformTransportsChromeHello, ServicePlatformTransportsPostQuantum:
	default:
		return fmt.Errorf("%w: ServiceKeyExchange names no mode for the platform transports", errInvalidSettings)
	}
	return nil
}

// The groups of settings, or the default's where settings is nil or names none.
func serviceKeyExchangeGroups(settings *ServiceKeyExchangeSettings) []tls.CurveID {
	if settings == nil || len(settings.Groups) == 0 {
		return DefaultServiceKeyExchangeSettings().Groups
	}
	return slices.Clone(settings.Groups)
}

// base (nil: a fresh config) held to §6.9's rule: TLS 1.3 only, groups alone, and a connection whose agreed group or
// certificate chain falls short refused after base's own VerifyConnection passes. A clone, so base's session cache
// is shared and base itself is untouched.
func serviceTlsConfig(base *tls.Config, groups []tls.CurveID) *tls.Config {
	var config *tls.Config
	if base == nil {
		config = &tls.Config{}
	} else {
		config = base.Clone()
	}
	groups = slices.Clone(groups)
	config.MinVersion = tls.VersionTLS13
	config.MaxVersion = tls.VersionTLS13
	config.CurvePreferences = groups
	baseVerify := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if baseVerify != nil {
			if err := baseVerify(state); err != nil {
				return err
			}
		}
		return checkServiceTlsState(state, groups)
	}
	return config
}

// §6.9's check of an established handshake: TLS 1.3, one of groups agreed, and a chain of strong keys.
func checkServiceTlsState(state tls.ConnectionState, groups []tls.CurveID) error {
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("%w: TLS version 0x%04x", ErrServiceTlsUnavailable, state.Version)
	}
	if !slices.Contains(groups, state.CurveID) {
		return fmt.Errorf("%w: key exchange %s", ErrServiceTlsUnavailable, state.CurveID)
	}
	return checkServiceCertificateChains(state)
}

// Accepts when some verified chain (or, where nothing verified a chain, the peer's certificates as sent) holds only
// keys §6.9 admits, the leaf included, so a P-256 authority vouches for nothing.
func checkServiceCertificateChains(state tls.ConnectionState) error {
	chains := state.VerifiedChains
	if len(chains) == 0 {
		chains = [][]*x509.Certificate{state.PeerCertificates}
	}
	var refusal error
	for _, chain := range chains {
		err := checkServiceCertificateChain(chain)
		if err == nil {
			return nil
		}
		if refusal == nil {
			refusal = err
		}
	}
	return refusal
}

// Accepts a chain of at least one certificate whose every key, the leaf's and each authority's, §6.9 admits; the
// refusal names the first certificate that falls short.
func checkServiceCertificateChain(chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: no certificate", ErrServiceTlsUnavailable)
	}
	for _, certificate := range chain {
		if err := checkServiceCertificateKey(certificate.PublicKey); err != nil {
			return fmt.Errorf("%w (%q)", err, certificate.Subject.CommonName)
		}
	}
	return nil
}

// RSA of 2,048 bits or more, or ECDSA P-384 or P-521.
func checkServiceCertificateKey(publicKey any) error {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < serviceTlsMinRsaBitCount {
			return fmt.Errorf("%w: an RSA key of %d bits in the chain", ErrServiceTlsUnavailable, key.N.BitLen())
		}
		return nil
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P384() || key.Curve == elliptic.P521() {
			return nil
		}
		return fmt.Errorf("%w: an ECDSA %s key in the chain", ErrServiceTlsUnavailable, key.Curve.Params().Name)
	default:
		return fmt.Errorf("%w: a %T key in the chain", ErrServiceTlsUnavailable, publicKey)
	}
}

// Wraps a round trip's TLS refusal, the server's alert for a group it lacks among them, in ErrServiceTlsUnavailable,
// so a caller sees UNAVAILABLE with the reason.
type serviceTlsTransport struct {
	transport http.RoundTripper
}

// Sends request through the transport below, a TLS refusal reported as ErrServiceTlsUnavailable (serviceTlsError).
func (self *serviceTlsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		return nil, serviceTlsError(err)
	}
	return response, nil
}

// Drops the idle connections of the transport below.
func (self *serviceTlsTransport) CloseIdleConnections() {
	if closer, ok := self.transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// err as ErrServiceTlsUnavailable where TLS refused the connection; err itself otherwise.
func serviceTlsError(err error) error {
	if err == nil || errors.Is(err, ErrServiceTlsUnavailable) {
		return err
	}
	var alert tls.AlertError
	var certificateErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	// a peer's alert reaches a TCP connection as crypto/tls's "remote error", whose alert type is unexported
	var opErr *net.OpError
	remoteAlert := errors.As(err, &opErr) && opErr.Op == "remote error"
	if remoteAlert || errors.As(err, &alert) || errors.As(err, &certificateErr) || errors.As(err, &recordErr) {
		return fmt.Errorf("%w: %w", ErrServiceTlsUnavailable, err)
	}
	return err
}

// A copy of transport held to §6.9's rule, its dial, its proxy and its roots kept: for a command that calls a URnetwork
// host outside any Sidecar, as ur's sign-in and sign-up do. A proxy that opens the TLS is a middlebox like any other,
// refused unless it has the group and a strong chain.
func NewServiceTlsTransport(transport *http.Transport) http.RoundTripper {
	held := transport.Clone()
	held.TLSClientConfig = serviceTlsConfig(held.TLSClientConfig, serviceKeyExchangeGroups(nil))
	// a transport with TLS settings of its own speaks HTTP/2 only where it is told to
	held.ForceAttemptHTTP2 = true
	return &serviceTlsTransport{transport: held}
}

// An http.Transport on its own dial, no proxy, held to §6.9 for groups: the default of the compute hosts, their
// collateral cache, ur.io, and the issuer a members endpoint signs its visitors in at.
func newServiceHttpTransport(groups []tls.CurveID) http.RoundTripper {
	return &serviceTlsTransport{transport: &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   serviceTlsConfig(nil, groups),
	}}
}
