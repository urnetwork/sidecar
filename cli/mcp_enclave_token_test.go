// The daemon's sign-in at the network's MCP enclave (mcp_enclave_token.go), against an enclave of the test's own: no server
// of URnetwork's and no browser is real.

package cli

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcpbridge"
)

// The certificate of httptest's server names it.
const testMcpEnclaveHost = "example.com"

type testMcpEnclave struct {
	server *httptest.Server

	stateLock sync.Mutex
	refresh   string
	// what the daemon keeps, and each value that it kept
	held *sidecar.McpEnclaveSignIn
	kept []string
	now  time.Time
}

func newTestMcpEnclave(t *testing.T) *testMcpEnclave {
	t.Helper()
	enclave := &testMcpEnclave{refresh: "refresh", now: time.Now()}
	origin := "https://" + testMcpEnclaveHost
	answer := func(w http.ResponseWriter, status int, value map[string]any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(value)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(mcpbridge.AttestationPath, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "evidence") })
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		answer(w, http.StatusOK, map[string]any{"issuer": origin, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token", "registration_endpoint": origin + "/register"})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		answer(w, http.StatusCreated, map[string]any{"client_id": "client-1"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		enclave.stateLock.Lock()
		defer enclave.stateLock.Unlock()
		r.ParseForm()
		if r.PostForm.Get("grant_type") == "refresh_token" && r.PostForm.Get("refresh_token") != enclave.refresh {
			answer(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		enclave.refresh += "+"
		answer(w, http.StatusOK, map[string]any{"access_token": "access of " + enclave.refresh, "token_type": "Bearer", "expires_in": 3600, "refresh_token": enclave.refresh})
	})
	enclave.server = httptest.NewTLSServer(mux)
	t.Cleanup(enclave.server.Close)
	return enclave
}

type testMcpEnclaveVerifier struct{ key [32]byte }

func (self *testMcpEnclaveVerifier) VerifyEvidence(ctx context.Context, serverName string, evidence []byte) (*mcpbridge.VerifiedEnclave, error) {
	return &mcpbridge.VerifiedEnclave{TlsKeySha256: self.key}, nil
}

// A daemon's sign-in over what the enclave's test keeps, as after a start of the daemon.
func (self *testMcpEnclave) signIn(t *testing.T) *urMcpEnclaveSignIn {
	t.Helper()
	certificate := self.server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	read := urMcpEnclaveRead(func(ctx context.Context) (*sidecar.McpEnclaveProvisioned, error) {
		return &sidecar.McpEnclaveProvisioned{State: "running", Address: "https://" + testMcpEnclaveHost + "/mcp"}, nil
	})
	return &urMcpEnclaveSignIn{
		settings: defaultUrMcpEnclaveSettings(), read: read,
		now: func() time.Time {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.now
		},
		held: func(resource string) (*sidecar.McpEnclaveSignIn, error) {
			if self.held == nil || self.held.Resource != resource {
				return nil, sidecar.ErrMcpEnclaveNoSignIn
			}
			return self.held, nil
		},
		keep: func(signIn *sidecar.McpEnclaveSignIn) error {
			self.held = signIn
			if signIn == nil {
				self.kept = append(self.kept, "")
			} else {
				self.kept = append(self.kept, signIn.RefreshToken)
			}
			return nil
		},
		check: func(ctx context.Context) (*mcpbridge.Carrier, error) {
			bridge := &mcpbridge.Bridge{
				Resolver: read, Verifier: &testMcpEnclaveVerifier{key: sha256.Sum256(certificate.RawSubjectPublicKeyInfo)}, RootCAs: roots,
				Dial: func(ctx context.Context, network string, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, self.server.Listener.Addr().String())
				},
			}
			return bridge.Check(ctx, io.Discard)
		},
	}
}

// The browser's return from the enclave's page.
func testMcpEnclaveReturn(t *testing.T, reply *urMcpEnclaveTokenReply, with url.Values) int {
	t.Helper()
	page, err := url.Parse(reply.AuthorizeUrl)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"state": {page.Query().Get("state")}, "iss": {"https://" + testMcpEnclaveHost}}
	for name, value := range with {
		values[name] = value
	}
	response, err := http.Get(page.Query().Get("redirect_uri") + "?" + values.Encode())
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

// The first call answers the page to sign in on, and so does every other while it stands open; who waits gets the token once
// the browser came back with the enclave's code. Another page's return changes nothing. The daemon keeps the refresh token,
// hands out the access token alone, refreshes it by itself, after a new start too, and asks for a new sign-in once the
// enclave ended this one.
func TestUrMcpEnclaveSignsInAndRefreshes(t *testing.T) {
	enclave := newTestMcpEnclave(t)
	signIn := enclave.signIn(t)
	opened, err := signIn.get(t.Context(), false, true)
	if err != nil || opened.AuthorizeUrl == "" || opened.AccessToken != "" {
		t.Fatalf("the first call: %+v %v", opened, err)
	}
	if again, err := signIn.get(t.Context(), false, true); err != nil || again.AuthorizeUrl != opened.AuthorizeUrl {
		t.Fatalf("a second call opened another page: %+v %v", again, err)
	}
	if status := testMcpEnclaveReturn(t, opened, url.Values{"state": {"another"}, "code": {"theirs"}}); status != http.StatusNotFound {
		t.Errorf("another page's return: %d", status)
	}
	if status := testMcpEnclaveReturn(t, opened, url.Values{"code": {"code-1"}}); status != http.StatusOK {
		t.Fatalf("the return: %d", status)
	}
	token, err := signIn.get(t.Context(), true, true)
	if err != nil || token.AccessToken != "access of refresh+" || token.AuthorizeUrl != "" || enclave.held == nil || enclave.held.RefreshToken != "refresh+" {
		t.Fatalf("the token: %+v %v, kept %v", token, err, enclave.kept)
	}
	if again, err := signIn.get(t.Context(), false, true); err != nil || again.AccessToken != token.AccessToken || len(enclave.kept) != 1 {
		t.Fatalf("a token that stands: %+v %v, kept %v", again, err, enclave.kept)
	}
	enclave.stateLock.Lock()
	enclave.now = enclave.now.Add(time.Hour)
	enclave.stateLock.Unlock()
	if next, err := signIn.get(t.Context(), false, true); err != nil || next.AccessToken != "access of refresh++" || enclave.held.RefreshToken != "refresh++" {
		t.Fatalf("an hour later: %+v %v, kept %v", next, err, enclave.kept)
	}
	if next, err := enclave.signIn(t).get(t.Context(), false, true); err != nil || next.AccessToken != "access of refresh+++" {
		t.Fatalf("after a new start: %+v %v", next, err)
	}
	enclave.stateLock.Lock()
	enclave.refresh = "ended"
	enclave.stateLock.Unlock()
	if ended, err := enclave.signIn(t).get(t.Context(), false, true); err != nil || ended.AuthorizeUrl == "" || enclave.held != nil {
		t.Fatalf("after the person ended it: %+v %v, held %v", ended, err, enclave.held)
	}
}

// After a no an agent is shown no other page, whichever of its processes asks. The person is, and an agent again after them.
func TestUrMcpEnclaveAsksOnceForAnAgent(t *testing.T) {
	enclave := newTestMcpEnclave(t)
	signIn := enclave.signIn(t)
	end := func(opened *urMcpEnclaveTokenReply) {
		t.Helper()
		_, open := signIn.standing()
		testMcpEnclaveReturn(t, opened, url.Values{"error": {"access_denied"}})
		if open != nil {
			<-open.done
		}
	}
	opened, err := signIn.get(t.Context(), false, true)
	if err != nil || opened.AuthorizeUrl == "" {
		t.Fatalf("the first page: %+v %v", opened, err)
	}
	end(opened)
	for range 2 {
		if again, err := signIn.get(t.Context(), false, true); !errors.Is(err, errUrMcpEnclaveAsked) {
			t.Fatalf("an agent after the no: %+v %v", again, err)
		}
	}
	own, err := signIn.get(t.Context(), false, false)
	if err != nil || own.AuthorizeUrl == "" || own.AuthorizeUrl == opened.AuthorizeUrl {
		t.Fatalf("the person: %+v %v", own, err)
	}
	end(own)
	if again, err := signIn.get(t.Context(), false, true); !errors.Is(err, errUrMcpEnclaveAsked) {
		t.Errorf("an agent after the person's own no: %+v %v", again, err)
	}
}

// A no reaches who waits, and nothing is kept.
func TestUrMcpEnclaveSignInRefused(t *testing.T) {
	enclave := newTestMcpEnclave(t)
	signIn := enclave.signIn(t)
	opened, err := signIn.get(t.Context(), false, true)
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() {
		_, err := signIn.get(t.Context(), true, true)
		waited <- err
	}()
	// the sign-in may end before the other call waits for it: that call then hears that the person was asked already
	testMcpEnclaveReturn(t, opened, url.Values{"error": {"access_denied"}})
	if err := <-waited; !errors.Is(err, mcpbridge.ErrSignInRefused) && !errors.Is(err, errUrMcpEnclaveAsked) {
		t.Errorf("who waits: %v", err)
	}
	if enclave.held != nil || len(enclave.kept) != 0 {
		t.Errorf("kept %v", enclave.kept)
	}
}

// URnetwork's record without the enclave's keys gives nothing to compare with, so the check of its evidence fails.
func TestUrMcpEnclaveNeedsTheProvisionedKeys(t *testing.T) {
	whole := sidecar.McpEnclaveProvisioned{
		State: "running", Address: "https://" + testMcpEnclaveHost + "/mcp", EnclaveId: sidecar.NewId().String(), Incarnation: 2,
		TlsSpkiSha256: hex.EncodeToString(make([]byte, 32)), SshHostKey: hex.EncodeToString(make([]byte, 32)),
	}
	for name, change := range map[string]func(provisioned *sidecar.McpEnclaveProvisioned){
		"no TLS key":      func(provisioned *sidecar.McpEnclaveProvisioned) { provisioned.TlsSpkiSha256 = "" },
		"a short TLS key": func(provisioned *sidecar.McpEnclaveProvisioned) { provisioned.TlsSpkiSha256 = "00" },
		"no host key":     func(provisioned *sidecar.McpEnclaveProvisioned) { provisioned.SshHostKey = "" },
		"no enclave":      func(provisioned *sidecar.McpEnclaveProvisioned) { provisioned.EnclaveId = "" },
		"no incarnation":  func(provisioned *sidecar.McpEnclaveProvisioned) { provisioned.Incarnation = 0 },
	} {
		provisioned := whole
		change(&provisioned)
		read := urMcpEnclaveRead(func(ctx context.Context) (*sidecar.McpEnclaveProvisioned, error) { return &provisioned, nil })
		if _, err := read.ProvisionedEnclave(t.Context(), ""); !errors.Is(err, errUrMcpEnclaveKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
	read := urMcpEnclaveRead(func(ctx context.Context) (*sidecar.McpEnclaveProvisioned, error) { return &whole, nil })
	if enclave, err := read.ProvisionedEnclave(t.Context(), ""); err != nil || enclave.Incarnation != 2 || len(enclave.SshHostKey) != 32 {
		t.Errorf("a whole record: %+v %v", enclave, err)
	}
}
