//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// A registered synthetic publication and its own in-process service. Start
// after browser sign-in, without making a connection or opening a key file.
// The listener test hook binds a counted session to its own front. The grant,
// generation, token, verification and retirement paths are the front's.
package fault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	fs150VisitorName   = "tls/443/room"
	fs150VisitorHost   = "room.a1b2c3d4e5.root.example"
	fs150VisitorOrigin = "https://" + fs150VisitorHost
)

// A single accounts grant. All other policy questions take the closed answer.
type fs150VisitorPolicy struct {
	sidecar.TlsFrontPolicy
	grant *sidecar.TlsPublishGrant
}

// Answer only the exact publication until its deadline.
func (self *fs150VisitorPolicy) PublishGrant(name string, host string, now time.Time) *sidecar.TlsPublishGrant {
	if name != fs150VisitorName || host != "room" || !now.Before(self.grant.Expires) {
		return nil
	}
	return self.grant
}

// The session sealer's disposable keychain, separate from the visitor token.
type fs150VisitorStore struct {
	stateLock sync.Mutex
	values    map[string][]byte
}

// Return a private copy as the sealer clears it after use.
func (self *fs150VisitorStore) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if value, ok := self.values[name]; ok {
		return bytes.Clone(value), nil
	}
	return nil, sidecar.ErrSidecarStoreAbsent
}

// Replace the stored copy without retaining the previous value.
func (self *fs150VisitorStore) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.values[name])
	self.values[name] = bytes.Clone(value)
	return nil
}

// Clear the disposable record on teardown.
func (self *fs150VisitorStore) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.values[name])
	delete(self.values, name)
	return nil
}

// Return matching record names in the order the store promises.
func (self *fs150VisitorStore) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var names []string
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// Configure two identical publications on independent listeners. Neither may
// accept the other's token, even though all claims and grant terms agree.
func fs150VerifyVisitor(ctx context.Context, world *Net, reject bool) error {
	now := world.Clock().Now()
	end := now.Add(41 * time.Second)
	userId, visitorNetworkId := sidecar.NewId(), sidecar.NewId()
	networkId, deviceId := sidecar.NewId(), sidecar.NewId()
	policy := &fs150VisitorPolicy{
		TlsFrontPolicy: sidecar.NewTlsFrontConfigPolicy(deviceId, func() *sidecar.ConfigState { return nil }),
		grant: &sidecar.TlsPublishGrant{
			GrantIds: [][]byte{sidecar.NewId().Bytes()}, Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS,
			AppMode: protocol.AclAppMode_ACL_APP_MODE_HTTP, Expires: end,
		},
	}
	store := &fs150VisitorStore{values: map[string][]byte{}}
	defer func() {
		names, _ := store.List("")
		for _, name := range names {
			store.Delete(name)
		}
	}()
	publish := func(withoutHandoff string) (*sidecar.TlsFront, string, error) {
		settings := sidecar.DefaultTlsFrontSettings()
		settings.TargetProbeInterval = 0
		listener := sidecar.NewTlsFrontTestListener(sidecar.NewId())
		front, err := sidecar.NewTlsFront(ctx, &sidecar.TlsFrontArgs{
			Settings: settings, Listener: listener, NetworkId: networkId, SidecarId: deviceId,
			Policy: policy, Clock: world.Clock(), Secrets: store, VisitorTokenInProcess: true,
			Target: &sidecar.TlsFrontTarget{
				Name: fs150VisitorName, ServerNames: []string{fs150VisitorHost}, LocalAddress: "127.0.0.1:8080",
			},
			Certificate: func(string) (*tls.Certificate, error) { return nil, net.ErrClosed },
			DialTarget:  func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		})
		if err != nil {
			return nil, "", err
		}
		if withoutHandoff != "" {
			claims, err := front.VerifyVisitorToken(fs150VisitorOrigin, withoutHandoff, now)
			if claims != nil || !errors.Is(err, sidecar.ErrTlsVisitorToken) {
				front.Close()
				return nil, "", errors.New("a service accepted a bearer before private delivery")
			}
		}
		token, err := listener.VisitorToken(front, fs150VisitorOrigin, userId, visitorNetworkId, now.Add(time.Hour))
		if err != nil {
			front.Close()
			return nil, "", err
		}
		response := httptest.NewRecorder()
		if err := listener.VisitorKeyResponse(front, fs150VisitorHost, response); err != nil {
			front.Close()
			return nil, "", err
		}
		if response.Code != http.StatusNotFound || response.Body.String() != "Not Found\n" ||
			len(response.Header()) != 3 || !slices.Equal(response.Header().Values("Cache-Control"), []string{"no-store"}) ||
			!slices.Equal(response.Header().Values("Content-Type"), []string{"text/plain; charset=utf-8"}) ||
			!slices.Equal(response.Header().Values("X-Content-Type-Options"), []string{"nosniff"}) {
			front.Close()
			return nil, "", errors.New("the retired visitor key route did not return the private 404")
		}
		return front, token, nil
	}
	accept := func(front *sidecar.TlsFront, token string) bool {
		claims, err := front.VerifyVisitorToken(fs150VisitorOrigin, token, now)
		return err == nil && claims != nil && claims.Subject == userId.String() && claims.NetworkId == visitorNetworkId.String() &&
			claims.Issuer == fs150VisitorOrigin && claims.Audience == fs150VisitorOrigin && claims.ClientId == "" &&
			claims.Route == "required" && claims.Charge == "none" && claims.IssuedAt == now.Unix() && claims.ExpireAt == end.Unix()
	}
	front, token, err := publish("")
	if err != nil {
		return err
	}
	defer front.Close()
	if !accept(front, token) {
		return errors.New("the service failed to authenticate its grant-bounded browser identity")
	}
	if !reject {
		return nil
	}
	// No desktop directory was delivered. Even this otherwise valid bearer
	// must leave the independent service with no identity.
	missing := &sidecar.TlsVisitorService{Name: fs150VisitorName, LocalAddress: "127.0.0.1:8080", Origin: fs150VisitorOrigin}
	if claims, err := missing.VerifyVisitorToken(token, now); claims != nil || !errors.Is(err, sidecar.ErrTlsVisitorToken) {
		return errors.New("a missing private handoff authorized a desktop service")
	}
	refused := func(service *sidecar.TlsFront, origin string, bearer string, at time.Time) bool {
		claims, err := service.VerifyVisitorToken(origin, bearer, at)
		return claims == nil && errors.Is(err, sidecar.ErrTlsVisitorToken)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("the visitor service did not receive a compact JWT")
	}
	legacy, err := fs150LegacyVisitor(parts[1])
	if err != nil {
		return err
	}
	if !refused(front, fs150VisitorOrigin, legacy, now) {
		return errors.New("the service accepted a legacy visitor token")
	}
	tag, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(tag) != 32 {
		return errors.New("unexpected visitor tag format")
	}
	tag[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(tag)
	if !refused(front, fs150VisitorOrigin, strings.Join(parts, "."), now) {
		return errors.New("the service accepted a damaged visitor tag")
	}
	if !refused(front, fs150VisitorOrigin+":8443", token, now) || !refused(front, fs150VisitorOrigin, token, end) {
		return errors.New("the service accepted a different origin or the exclusive expiry")
	}
	other, second, err := publish(token)
	if err != nil {
		return err
	}
	defer other.Close()
	if !accept(other, second) || !refused(other, fs150VisitorOrigin, token, now) || !refused(front, fs150VisitorOrigin, second, now) {
		return errors.New("each service must accept only its own generation")
	}
	if !accept(front, token) {
		return errors.New("refusal disabled the intact browser identity")
	}
	if err := front.Close(); err != nil {
		return err
	}
	if !refused(front, fs150VisitorOrigin, token, now) || !accept(other, second) {
		return errors.New("closing one front must retire exactly its own generation")
	}
	return nil
}

// The retired profile with the very same claims. A disposable, independent
// fixture signs it and checks the signature before the service refuses it.
func fs150LegacyVisitor(payload string) (string, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	defer clear(private)
	encode := base64.RawURLEncoding.EncodeToString
	thumbprint := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + encode(public) + `"}`))
	header := `{"alg":"EdDSA","typ":"JWT","kid":"` + encode(thumbprint[:]) + `"}`
	input := encode([]byte(header)) + "." + payload
	signature := ed25519.Sign(private, []byte(input))
	if !ed25519.Verify(public, []byte(input), signature) {
		return "", errors.New("invalid legacy visitor fixture")
	}
	return input + "." + encode(signature), nil
}
