//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An endpoint whose links are words.
type tlsPublishLinkTestEndpoint struct {
	tlsPublishEndpoint
	address string
	longest time.Duration
	made    int
	ended   int
	err     error
}

func (self *tlsPublishLinkTestEndpoint) makeLink(address string, longest time.Duration) (string, error) {
	if self.err != nil {
		return "", self.err
	}
	self.address, self.longest, self.made = address, longest, self.made+1
	return fmt.Sprintf("%s/secret-%d", address, self.made), nil
}

func (self *tlsPublishLinkTestEndpoint) endLink() {
	self.ended += 1
}

// The front of a publication that makes its own links, and the endpoint that makes them with this device's key.
func newTlsPublishLinkFixture(t *testing.T) (*tlsFrontFixture, *sidecarTlsPublishEndpoint, *tlsLinkTestPublisher, *TlsPublishGrant) {
	t.Helper()
	device := newTlsLinkTestPublisher(t)
	var grant *TlsPublishGrant
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.ownLinks, fixture.sidecarId = true, device.sidecarId
		grant = fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_LINK, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.Expires = fixture.clock.Now().Add(48 * time.Hour)
		fixture.policy.signerGrants[device.sidecarId] = grant
		fixture.policy.identityKeys[device.sidecarId] = device.privateKey.PublicKey()
	})
	return fixture, &sidecarTlsPublishEndpoint{front: fixture.front, sign: device.sign}, device, grant
}

func tlsPublishLinkTestToken(t *testing.T, link string) *protocol.TlsLinkToken {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := base64.RawURLEncoding.DecodeString(parsed.Query().Get("t"))
	if err != nil {
		t.Fatal(err)
	}
	signed, token := &bridge.Signed{}, &protocol.TlsLinkToken{}
	if err := errors.Join(proto.Unmarshal(encoded, signed), proto.Unmarshal(signed.GetBody(), token)); err != nil {
		t.Fatal(err)
	}
	return token
}

// A publication has one link. A new one ends the one before: the link, the cookie it was traded for and a WebSocket
// that came by it. The end of the link lets nobody in.
func TestTlsPublishLinkIsOneAtATime(t *testing.T) {
	fixture, endpoint, device, grant := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName
	enter := func(link string) []*http.Cookie {
		t.Helper()
		response := tlsLinkTestOpen(t, client, link)
		if response.StatusCode != http.StatusFound {
			t.Fatalf("a link that counts: %d", response.StatusCode)
		}
		return response.Cookies()
	}
	refused := func(name string, link string, cookies []*http.Cookie) {
		t.Helper()
		if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 {
			t.Errorf("%s: the link answered %d", name, response.StatusCode)
		}
		if response := tlsLinkTestVisitParts(t, client, cookies...); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s: the cookie answered %d", name, response.StatusCode)
		}
	}
	// what this device signs beside the publication is no link of it
	aside := device.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(time.Hour))
	if response := tlsLinkTestOpen(t, client, TlsLinkUrl(tlsFrontTestServerName, aside)); response.StatusCode != http.StatusForbidden {
		t.Fatalf("before any link: %d", response.StatusCode)
	}

	first, err := endpoint.makeLink(address, time.Hour)
	if err != nil || !strings.HasPrefix(first, address+tlsLinkPath+"?t=") {
		t.Fatalf("%q, %v", first, err)
	}
	if token := tlsPublishLinkTestToken(t, first); token.GetExpireTimeMillis() != uint64(grant.Expires.UnixMilli()) || token.GetHost() != tlsFrontTestServerName {
		t.Fatalf("%+v", token)
	}
	firstCookies := enter(first)
	if response := tlsLinkTestVisitParts(t, client, firstCookies...); response.StatusCode != http.StatusOK {
		t.Fatalf("its cookie: %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)
	conn, err := fixture.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cookies := []string{}
	for _, cookie := range firstCookies {
		cookies = append(cookies, cookie.Name+"="+cookie.Value)
	}
	io.WriteString(conn, "GET /socket HTTP/1.1\r\nHost: "+tlsFrontTestServerName+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-Fetch-Site: same-origin\r\n"+
		"Sec-Fetch-Mode: websocket\r\nSec-Fetch-Dest: websocket\r\nCookie: "+strings.Join(cookies, "; ")+"\r\n\r\n")
	reader := bufio.NewReader(conn)
	if response, err := http.ReadResponse(reader, nil); err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the WebSocket: %+v, %v", response, err)
	}
	fixture.backend.nextRequest(t)

	second, err := endpoint.makeLink(address, time.Hour)
	if err != nil || second == first {
		t.Fatalf("a new link: %v", err)
	}
	client.CloseIdleConnections()
	if _, err := reader.ReadByte(); err == nil {
		t.Error("the WebSocket went on after the new link")
	}
	refused("the one before", first, firstCookies)
	refused("one signed beside it", TlsLinkUrl(tlsFrontTestServerName, aside), nil)
	secondCookies := enter(second)
	if response := tlsLinkTestVisitParts(t, client, secondCookies...); response.StatusCode != http.StatusOK {
		t.Fatalf("the new one's cookie: %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)

	endpoint.endLink()
	client.CloseIdleConnections()
	refused("after its end", second, secondCookies)
	if dials, _ := fixture.backend.counts(); dials != 3 {
		t.Errorf("%d dials for three visits", dials)
	}
}

// A link can't be made where the grant in force is no link's, and one that couldn't be signed leaves the one before.
func TestTlsPublishLinkNeedsItsGrantAndItsKey(t *testing.T) {
	fixture, endpoint, device, grant := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName + ":8443"
	first, err := endpoint.makeLink(address, time.Hour)
	if err != nil || !strings.HasPrefix(first, address+"/") {
		t.Fatalf("%q, %v", first, err)
	}
	locked := errors.New("the key is locked")
	endpoint.sign = func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		return nil, locked
	}
	if link, err := endpoint.makeLink(address, time.Hour); link != "" || !errors.Is(err, locked) {
		t.Fatalf("%q, %v", link, err)
	}
	if response := tlsLinkTestOpen(t, client, first); response.StatusCode != http.StatusFound {
		t.Fatalf("the one before: %d", response.StatusCode)
	}
	endpoint.sign = device.sign
	// under a grant with no end a link has one
	fixture.policy.stateLock.Lock()
	grant.Expires = time.Time{}
	fixture.policy.stateLock.Unlock()
	standing, err := endpoint.makeLink(address, time.Hour)
	if err != nil || tlsPublishLinkTestToken(t, standing).GetExpireTimeMillis() != uint64(fixture.clock.Now().Add(time.Hour).UnixMilli()) {
		t.Fatalf("%v", err)
	}
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if link, err := endpoint.makeLink(address, time.Hour); link != "" || !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Fatalf("under members: %q, %v", link, err)
	}
}

// Only a publication for whoever has the link has one, made as it opens and gone as it ends. It is in no result, which
// the status and an agent's tool answer from.
func TestTlsPublishLinkIsThePublicationsAndNoResults(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	endpoints := []*tlsPublishLinkTestEndpoint{}
	backend.wrap = func(endpoint tlsPublishEndpoint) tlsPublishEndpoint {
		made := &tlsPublishLinkTestEndpoint{tlsPublishEndpoint: endpoint}
		endpoints = append(endpoints, made)
		return made
	}
	for host, settings := range map[string]*TlsPublishSettings{
		"open": {Audience: TlsPublishAudiencePublic}, "raw": {Audience: TlsPublishAudienceLink, Tcp: true},
	} {
		settings.Host, settings.Target = host, target
		if _, err := publisher.publish(t.Context(), settings); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if _, err := publisher.newLink(tlsNameOf(host)); !errors.Is(err, ErrTlsPublishNoLink) || publisher.linkOf(tlsNameOf(host)) != "" {
			t.Errorf("%s: %v", host, err)
		}
	}
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, Port: 8443, Audience: TlsPublishAudienceLink})
	if err != nil {
		t.Fatal(err)
	}
	const name = "tls/8443/blog"
	endpoint := endpoints[len(endpoints)-1]
	first := publisher.linkOf(name)
	if first != result.Url+"/secret-1" || endpoint.address != result.Url || endpoint.longest != DefaultSidecarTlsSettings().PublishLinkCertificateLifetime {
		t.Fatalf("%q, %+v", first, endpoint)
	}
	second, err := publisher.newLink(name)
	if err != nil || second == first || publisher.linkOf(name) != second {
		t.Fatalf("%q after %q, %v", second, first, err)
	}
	statuses := []*DaemonTlsPublishStatus{newDaemonTlsPublishStatus(result)}
	for _, listed := range publisher.list() {
		statuses = append(statuses, newDaemonTlsPublishStatus(listed))
	}
	if said, err := json.Marshal(statuses); err != nil || strings.Contains(string(said), "secret") || strings.Contains(fmt.Sprintf("%+v", result), "secret") {
		t.Errorf("the link is in %s, %v", said, err)
	}
	// one that can't be made leaves the one before
	endpoint.err = ErrTlsPublishUnavailable
	if _, err := publisher.newLink(name); !errors.Is(err, ErrTlsPublishUnavailable) || publisher.linkOf(name) != second {
		t.Fatalf("%q, %v", publisher.linkOf(name), err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 8443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.newLink(name); !errors.Is(err, ErrTlsPublishAbsent) || publisher.linkOf(name) != "" {
		t.Fatalf("%q, %v", publisher.linkOf(name), err)
	}
}

// At the real gate: a change to whoever has the link makes one, under the new grant, and a change away ends it.
func TestTlsRefileMakesAndEndsTheLink(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	endpoint := &tlsPublishLinkTestEndpoint{}
	backend.wrap = func(served tlsPublishEndpoint) tlsPublishEndpoint {
		endpoint.tlsPublishEndpoint = served
		return endpoint
	}
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	settings.Decision = world.decision(world.pendingRequest(err))
	if _, err := publisher.publish(t.Context(), settings); err != nil || publisher.linkOf("tls/443/blog") != "" || endpoint.made != 0 {
		t.Fatalf("under members: %v, %+v", err, endpoint)
	}
	for _, change := range []struct {
		audience    string
		made, ended int
	}{{audience: TlsPublishAudienceLink, made: 1, ended: 1}, {audience: TlsPublishAudienceMembers, made: 1, ended: 2}} {
		refile := &TlsRefileSettings{Host: "blog", Audience: change.audience}
		_, err := publisher.refile(t.Context(), refile)
		refile.Decision = world.decision(world.pendingRequest(err))
		if _, err := publisher.refile(t.Context(), refile); err != nil {
			t.Fatalf("%s: %v", change.audience, err)
		}
		if link := publisher.linkOf("tls/443/blog"); (link != "") != (change.audience == TlsPublishAudienceLink) || endpoint.made != change.made || endpoint.ended != change.ended {
			t.Errorf("%s: %q, %+v", change.audience, link, endpoint)
		}
	}
	if len(publisher.list()) != 1 {
		t.Error("the publication went")
	}
}
