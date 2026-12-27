//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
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

	"github.com/urnetwork/sidecar/protocol"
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

func (self *tlsPublishLinkTestEndpoint) makeLink(address string, longest time.Duration, before string) (string, error) {
	if self.err != nil {
		return "", self.err
	}
	if before != "" {
		self.address, self.longest = address, longest
		return before, nil
	}
	self.address, self.longest, self.made = address, longest, self.made+1
	return fmt.Sprintf("%s/secret-%d", address, self.made), nil
}

func (self *tlsPublishLinkTestEndpoint) endLink() {
	self.ended += 1
}

// The front of a publication that makes its own links, the endpoint that makes them, and this device's own key.
func newTlsPublishLinkFixture(t *testing.T) (*tlsFrontFixture, *sidecarTlsPublishEndpoint, *tlsLinkTestPublisher, *TlsPublishGrant) {
	t.Helper()
	device := newTlsLinkTestPublisher(t)
	var grant *TlsPublishGrant
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.ownLinks, fixture.sidecarId = true, device.sidecarId
		grant = fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_LINK, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.Expires = fixture.clock.Now().Add(20 * time.Hour)
		fixture.policy.signerGrants[device.sidecarId] = grant
		fixture.policy.identityKeys[device.sidecarId] = device.privateKey.PublicKey()
	})
	return fixture, &sidecarTlsPublishEndpoint{front: fixture.front}, device, grant
}

// The secret that link carries, as the link writes it.
func tlsPublishLinkTestSecret(t *testing.T, link string) string {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query().Get("t")
}

func tlsPublishLinkTestRefused(t *testing.T, client *http.Client, name string, link string) {
	t.Helper()
	if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 {
		t.Errorf("%s: the link answered %d", name, response.StatusCode)
	}
	if response := tlsLinkTestVisit(t, client, tlsPublishLinkTestSecret(t, link)); response.StatusCode != http.StatusForbidden {
		t.Errorf("%s: the cookie answered %d", name, response.StatusCode)
	}
}

// A publication has one link, short enough for any chat. A new one ends the one before: the link, the cookie it was
// traded for and a WebSocket that came by it. The end of the link lets nobody in.
func TestTlsPublishLinkIsOneAtATime(t *testing.T) {
	fixture, endpoint, _, _ := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName
	newLink := func() string {
		t.Helper()
		link, err := endpoint.makeLink(address, time.Hour, "")
		client.CloseIdleConnections()
		if err != nil || !strings.HasPrefix(link, address+tlsLinkPath+"?t=") || len(link) != len(address+tlsLinkPath+"?t=")+43 {
			t.Fatalf("%q, %v", link, err)
		}
		return link
	}
	enter := func(link string) *http.Cookie {
		t.Helper()
		response := tlsLinkTestOpen(t, client, link)
		if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/" || response.Header.Get("Referrer-Policy") != "no-referrer" ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 1 {
			t.Fatalf("a link that counts: %d, %d cookies", response.StatusCode, len(response.Cookies()))
		}
		cookie := response.Cookies()[0]
		if cookie.Name != tlsLinkCookieName || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode ||
			cookie.MaxAge != int((12*time.Hour)/time.Second) {
			t.Fatalf("%s for %d s", cookie.Name, cookie.MaxAge)
		}
		if response := tlsLinkTestVisitParts(t, client, cookie); response.StatusCode != http.StatusOK {
			t.Fatalf("its cookie: %d", response.StatusCode)
		}
		if request := fixture.backend.nextRequest(t); len(request.header.Values("Cookie")) != 0 {
			t.Error("the service saw the cookie")
		}
		return cookie
	}

	first := newLink()
	cookie := enter(first)
	conn, err := fixture.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /socket HTTP/1.1\r\nHost: "+tlsFrontTestServerName+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-Fetch-Site: same-origin\r\n"+
		"Sec-Fetch-Mode: websocket\r\nSec-Fetch-Dest: websocket\r\nCookie: "+cookie.Name+"="+cookie.Value+"\r\n\r\n")
	reader := bufio.NewReader(conn)
	if response, err := http.ReadResponse(reader, nil); err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the WebSocket: %+v, %v", response, err)
	}
	fixture.backend.nextRequest(t)

	second := newLink()
	if second == first {
		t.Fatal("the new link is the one before")
	}
	if _, err := reader.ReadByte(); err == nil {
		t.Error("the WebSocket went on after the new link")
	}
	tlsPublishLinkTestRefused(t, client, "the one before", first)
	enter(second)
	endpoint.endLink()
	client.CloseIdleConnections()
	tlsPublishLinkTestRefused(t, client, "after its end", second)
	if dials, _ := fixture.backend.counts(); dials != 3 {
		t.Errorf("%d dials for three visits", dials)
	}
}

// Only the whole secret opens, at the front that made it, under the grant and for the time it was made for. The front
// itself holds its hash alone.
func TestTlsPublishLinkRefusesAnythingElse(t *testing.T) {
	fixture, endpoint, device, grant := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName
	none := TlsLinkUrl(tlsFrontTestServerName, bytes.Repeat([]byte{0}, tlsLinkSecretByteCount))
	tlsPublishLinkTestRefused(t, client, "before any link", none)
	link, err := endpoint.makeLink(address, time.Hour, "")
	client.CloseIdleConnections()
	if err != nil {
		t.Fatal(err)
	}
	secret := tlsPublishLinkTestSecret(t, link)
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) != tlsLinkSecretByteCount || fixture.front.currentLink().secretSha256 != sha256.Sum256(decoded) {
		t.Fatalf("%d bytes, %v", len(decoded), err)
	}
	// the last letter's two unused bits set, which a lax decoder reads as the same secret
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	alike := secret[:len(secret)-1] + string(letters[strings.IndexByte(letters, secret[len(secret)-1])|1])
	decoded[7] ^= 1
	at := address + tlsLinkPath + "?t="
	for name, refused := range map[string]string{
		"nothing": at, "a zero secret": none, "a changed one": TlsLinkUrl(tlsFrontTestServerName, decoded), "a part": at + secret[:42],
		"more": at + secret + "A", "another spelling": at + alike,
		"a token of this device's": TlsLinkUrl(tlsFrontTestServerName, device.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(time.Hour))),
	} {
		tlsPublishLinkTestRefused(t, client, name, refused)
	}
	// another device that holds the grant signs tokens as before
	other := newTlsLinkTestPublisher(t)
	fixture.policy.stateLock.Lock()
	fixture.policy.signerGrants[other.sidecarId], fixture.policy.identityKeys[other.sidecarId] = grant, other.privateKey.PublicKey()
	fixture.policy.stateLock.Unlock()
	signed := TlsLinkUrl(tlsFrontTestServerName, other.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(time.Hour)))
	for _, opens := range []string{link, signed} {
		if response := tlsLinkTestOpen(t, client, opens); response.StatusCode != http.StatusFound {
			t.Fatalf("one that counts: %d", response.StatusCode)
		}
	}
	// at a front of the same name that didn't make it
	elsewhere, _, _ := newTlsLinkFixture(t)
	tlsPublishLinkTestRefused(t, elsewhere.httpClient(tlsAlpnHttp11), "another listener", link)

	// its cookie ends with it, and it with its grant's end
	fixture.clock.advance(19 * time.Hour)
	response := tlsLinkTestOpen(t, client, link)
	if response.StatusCode != http.StatusFound || response.Cookies()[0].MaxAge != int(time.Hour/time.Second) {
		t.Fatalf("an hour before its end: %d", response.StatusCode)
	}
	fixture.clock.advance(time.Hour)
	if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusNotFound {
		t.Errorf("at its end, with no grant left: %d", response.StatusCode)
	}
	if response := tlsLinkTestVisit(t, client, secret); response.StatusCode != http.StatusForbidden {
		t.Errorf("its cookie at its end: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// The guest link of a publish opens its endpoint (§13.10), under the 32-byte id of a grant an approval activated as
// under a policy rule's 16: it names the rule that ends last and ends with it, or longest from now where none ends, and
// carries the port where that is not 443. Under any other audience, and once the grant ended, there is none to make.
func TestTlsGuestLinkOpensThePublishItWasMadeFor(t *testing.T) {
	fixture, endpoint, _, grant := newTlsPublishLinkFixture(t)
	policy := fixture.policy
	now := fixture.clock.Now()
	longest := 7 * 24 * time.Hour
	address := "https://" + tlsFrontTestServerName
	client := fixture.httpClient(tlsAlpnHttp11)
	activated := sha256.Sum256([]byte("a grant an approval activated"))
	for _, c := range []struct {
		grantId []byte
		expires time.Time
		want    time.Time
	}{
		{grantId: NewId().Bytes(), expires: now.Add(48 * time.Hour), want: now.Add(48 * time.Hour)},
		{grantId: activated[:], expires: now.Add(48 * time.Hour), want: now.Add(48 * time.Hour)},
		{grantId: activated[:], want: now.Add(longest)},
	} {
		func() {
			policy.stateLock.Lock()
			defer policy.stateLock.Unlock()
			grant.GrantIds, grant.Expires = [][]byte{c.grantId}, c.expires
		}()
		link, err := endpoint.makeLink(address, longest, "")
		client.CloseIdleConnections()
		if err != nil {
			t.Fatalf("a grant id of %d bytes: %v", len(c.grantId), err)
		}
		if made := fixture.front.currentLink(); made.host != tlsFrontTestServerName || !made.until.Equal(c.want) || !bytes.Equal(made.grantId, c.grantId) {
			t.Errorf("a grant id of %d bytes: the link is at %q until %s", len(c.grantId), made.host, made.until)
		}
		if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusFound {
			t.Errorf("a grant id of %d bytes: the front answered its link %d", len(c.grantId), response.StatusCode)
		}
	}
	link, err := endpoint.makeLink(address+":8443", longest, "")
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := url.Parse(link); err != nil || parsed.Host != tlsFrontTestServerName+":8443" {
		t.Errorf("on 8443 the link is %v, %v", parsed, err)
	}
	func() {
		policy.stateLock.Lock()
		defer policy.stateLock.Unlock()
		grant.Expires = now.Add(time.Hour)
	}()
	fixture.clock.advance(time.Hour)
	if link, err := endpoint.makeLink(address, longest, ""); !errors.Is(err, ErrTlsPublishUnavailable) || link != "" {
		t.Errorf("a grant that ended made %q (%v)", link, err)
	}
	policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if link, err := endpoint.makeLink(address, longest, ""); !errors.Is(err, ErrTlsPublishUnavailable) || link != "" {
		t.Errorf("a members publish made %q (%v)", link, err)
	}
}

// A link can't be made where the grant in force is no link's. It opens nothing once its grant is another one, and under a
// grant with no end it has one.
func TestTlsPublishLinkNeedsItsGrant(t *testing.T) {
	fixture, endpoint, _, grant := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName + ":8443"
	link := func() string {
		t.Helper()
		link, err := endpoint.makeLink(address, time.Hour, "")
		client.CloseIdleConnections()
		if err != nil || !strings.HasPrefix(link, address+"/") {
			t.Fatalf("%q, %v", link, err)
		}
		if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusFound {
			t.Fatalf("a link that counts: %d", response.StatusCode)
		}
		return link
	}
	first := link()
	fixture.policy.stateLock.Lock()
	grant.GrantIds = [][]byte{NewId().Bytes()}
	fixture.policy.stateLock.Unlock()
	tlsPublishLinkTestRefused(t, client, "under another grant", first)
	fixture.policy.stateLock.Lock()
	grant.Expires = time.Time{}
	fixture.policy.stateLock.Unlock()
	standing := link()
	fixture.clock.advance(time.Hour)
	tlsPublishLinkTestRefused(t, client, "under a grant with no end", standing)
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if link, err := endpoint.makeLink(address, time.Hour, ""); link != "" || !errors.Is(err, ErrTlsPublishUnavailable) {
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

// After a start the link that was given away opens the name again, and nothing else is taken for one.
func TestTlsPublishLinkOpensAgainAfterAStart(t *testing.T) {
	fixture, endpoint, _, _ := newTlsPublishLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	address := "https://" + tlsFrontTestServerName
	link, err := endpoint.makeLink(address, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	// the front of a start knows no link
	endpoint.endLink()
	client.CloseIdleConnections()
	tlsPublishLinkTestRefused(t, client, "before it is made again", link)
	for _, before := range []string{"https://" + tlsFrontTestServerName, link + "A", link[:len(link)-1], address + tlsLinkPath + "?t="} {
		if made, err := endpoint.makeLink(address, time.Hour, before); made != "" || !errors.Is(err, ErrTlsLinkToken) || strings.Contains(err.Error(), before) {
			t.Errorf("a link of another form: %q, %v", made, err)
		}
	}
	again, err := endpoint.makeLink(address, time.Hour, link)
	client.CloseIdleConnections()
	if err != nil || again != link {
		t.Fatalf("the link changed: %v", err)
	}
	if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusFound {
		t.Fatalf("the link after a start: %d", response.StatusCode)
	}
}
