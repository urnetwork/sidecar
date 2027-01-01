//go:build pagestack_member && !js && !sidecar_http && !ios_extension

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What the staged browser's companions share: a world whose origins are the staged ones, the browser's sign-in and
// client, and the services' answers and notices on their way to it.

// Wakes the relay after the fixture's push store records a service notice.
type stagedBrowserPush struct {
	*sidecartest.FakePush
	changed *connect.Monitor
}

func (self *stagedBrowserPush) Hint(ctx context.Context, clientIds []connect.Id, hint *sidecar.ClientHint) error {
	if err := self.FakePush.Hint(ctx, clientIds, hint); err != nil {
		return err
	}
	self.changed.NotifyAll()
	return nil
}

func (self *stagedBrowserPush) HintSidecars(ctx context.Context, sidecarIds []connect.Id, hint *sidecar.ClientHint) error {
	if err := self.FakePush.HintSidecars(ctx, sidecarIds, hint); err != nil {
		return err
	}
	self.changed.NotifyAll()
	return nil
}

// Hands each notice to the client it names, through hintClient, or to here for one that own takes.
func (self *stagedBrowserPush) forward(t *testing.T, hintClient func(ctx context.Context, clientId connect.Id, hint *sidecar.ClientHint) error, own func(clientId connect.Id, hint *sidecar.ClientHint) bool) {
	poll, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		read := 0
		for {
			changed := self.changed.NotifyChannel()
			items := self.AllHints()
			for ; read < len(items); read++ {
				item := items[read]
				if own(item.ClientId, item.Hint) {
					continue
				}
				if err := hintClient(poll, item.ClientId, item.Hint); err != nil && poll.Err() == nil {
					t.Errorf("forward service hint to poll: %v", err)
					return
				}
			}
			select {
			case <-poll.Done():
				return
			case <-changed:
			}
		}
	}()
	t.Cleanup(func() { stop(); <-done })
}

// The world behind the staged origins, on the clock's real time, and the domain they share.
func newStagedBrowserWorld(t *testing.T) (*sidecartest.Net, string, *stagedBrowserPush) {
	port, err := strconv.Atoi(os.Getenv("PAGESTACK_PORT"))
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("invalid staged fixture port")
	}
	netSettings := sidecartest.DefaultNetSettings()
	netSettings.ClockStart = time.Now()
	domain := "sidecartest.example:" + strconv.Itoa(port)
	netSettings.Api = sidecartest.DefaultFakeApiSettings()
	netSettings.Api.Origin, netSettings.Api.AuthOrigin = "https://api."+domain, "https://auth."+domain
	netSettings.Api.ServiceDomain = domain
	world := sidecartest.NewNet(t.Context(), netSettings)
	t.Cleanup(world.Close)
	push := &stagedBrowserPush{FakePush: world.Fakes().Push, changed: connect.NewMonitor()}
	engineHost := world.Fakes().ServiceHost()
	engineHost.Push = push
	world.AddEngines(engineHost)
	return world, domain, push
}

// Tells the runner that the companion serves, with what the browser's side needs to know.
func stagedBrowserReady(t *testing.T, ready string, info []byte) {
	if err := os.WriteFile(ready+".tmp", info, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ready+".tmp", ready); err != nil {
		t.Fatal(err)
	}
}

func stagedBrowserReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// The services as the staged browser asks for them: /service/<name>/<path>. The browser signs in once, with code, and gets
// one client.
type stagedBrowserServices struct {
	world   *sidecartest.Net
	api     *sidecartest.FakeApi
	domain  string
	code    string
	session string
	network sidecar.Id
	member  sidecar.Id
	// the client of the device that may let the browser in, zero for none
	signer sidecar.Id
	// runs after each answer to the browser's own client, nil for nothing
	answered func(request *http.Request, status int)

	// The browser's tokens and proofs carry real time, or a time as far ahead of it as the runner moved both.
	clockLock sync.Mutex
	ahead     time.Duration

	stateLock     sync.Mutex
	codeUsed      bool
	browserClient sidecar.Id
}

func newStagedBrowserServices(world *sidecartest.Net, api *sidecartest.FakeApi, domain string, network sidecar.Id, member sidecar.Id, signer sidecar.Id) *stagedBrowserServices {
	claims, _ := json.Marshal(map[string]any{"network_id": network, "user_id": member, "exp": time.Now().Add(time.Hour).Unix(), "nonce": sidecar.NewId()})
	return &stagedBrowserServices{
		world:   world,
		api:     api,
		domain:  domain,
		code:    sidecar.NewId().String(),
		session: "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(claims) + "." + base64.RawURLEncoding.EncodeToString(sidecar.NewId().Bytes()),
		network: network,
		member:  member,
		signer:  signer,
	}
}

// Brings the shared clock up to now, as each request does.
func (self *stagedBrowserServices) advance() {
	self.clockLock.Lock()
	defer self.clockLock.Unlock()
	self.world.Clock().AdvanceTo(time.Now().Add(self.ahead))
}

// Lets time pass for the services. The runner moves its browser's clock with it.
func (self *stagedBrowserServices) pass(timeout time.Duration) {
	func() {
		self.clockLock.Lock()
		defer self.clockLock.Unlock()
		self.ahead += timeout
	}()
	self.advance()
}

// Lets the same person sign in once more, in another browser or in one that was cleared, and returns the code for it.
func (self *stagedBrowserServices) again() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.code, self.codeUsed, self.browserClient = sidecar.NewId().String(), false, sidecar.Id{}
	return self.code
}

// The browser's client, zero before it has one.
func (self *stagedBrowserServices) browser() sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.browserClient
}

func (self *stagedBrowserServices) serve(w http.ResponseWriter, r *http.Request) {
	service, path, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/service/"), "/")
	if !ok || !strings.HasPrefix(r.URL.Path, "/service/") || !slices.Contains([]string{"api", "auth", "evs", "gkm", "sockets"}, service) {
		http.NotFound(w, r)
		return
	}
	if service == "api" && r.Method == "POST" && path == "auth/code-login" {
		var p struct {
			Code string `json:"auth_code"`
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Code != self.code || self.codeUsed {
			w.WriteHeader(403)
			return
		}
		self.codeUsed = true
		stagedBrowserReply(w, map[string]string{"by_jwt": self.session})
		return
	}
	if service == "api" && r.Method == "POST" && path == "network/auth-client" && r.Header.Get("Authorization") == "Bearer "+self.session {
		var p struct {
			NoEgress  bool `json:"declares_no_egress"`
			Admin     bool `json:"admin_refused"`
			Strict    bool `json:"strict_exp"`
			Ephemeral bool `json:"ephemeral"`
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.codeUsed || self.browserClient != (sidecar.Id{}) || json.NewDecoder(r.Body).Decode(&p) != nil || !p.NoEgress || !p.Admin || !p.Strict || p.Ephemeral {
			w.WriteHeader(403)
			return
		}
		id, token, ok := self.api.NewPageClient(self.network, self.member, self.signer)
		if !ok {
			w.WriteHeader(403)
			return
		}
		self.browserClient = id
		stagedBrowserReply(w, map[string]any{"by_client_jwt": token, "client_id": id, "admin_refused": true, "strict_exp": true, "declares_no_egress": true})
		return
	}
	request := r.Clone(r.Context())
	request.URL.Scheme = "https"
	request.URL.Host = service + "." + self.domain
	request.Host = request.URL.Host
	request.URL.Path = "/" + path
	request.URL.RawPath = ""
	request.RequestURI = ""
	res, err := self.api.Transport().RoundTrip(request)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer res.Body.Close()
	for name, values := range res.Header {
		for _, val := range values {
			w.Header().Add(name, val)
		}
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
	if self.answered != nil {
		self.answered(request, res.StatusCode)
	}
}
