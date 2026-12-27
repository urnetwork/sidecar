//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A WebSocket through the front, open, and its reader.
func tlsRecheckTestSocket(t *testing.T, fixture *tlsFrontFixture, path string, session string) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := fixture.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		t.Fatal(err)
	}
	cookie := ""
	if session != "" {
		cookie = "Cookie: " + tlsSessionCookieName + "=" + session + "\r\n"
	}
	io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+tlsFrontTestServerName+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-Fetch-Site: same-origin\r\n"+
		"Sec-Fetch-Mode: websocket\r\nSec-Fetch-Dest: websocket\r\n"+cookie+"\r\n")
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%s: upgrade: %+v %v", path, response, err)
	}
	return conn, reader
}

// Whether the open socket still carries bytes both ways.
func tlsRecheckTestEchoes(conn *tls.Conn, reader *bufio.Reader) bool {
	if _, err := io.WriteString(conn, "frame"); err != nil {
		return false
	}
	conn.SetReadDeadline(time.Now().Add(tlsFrontTestGuard))
	echo := make([]byte, len("frame"))
	_, err := io.ReadFull(reader, echo)
	return err == nil && string(echo) == "frame"
}

// A WebSocket that is open when its visitor loses their way in ends at the next check, and one whose visitor keeps it
// goes on through any number of them.
func TestTlsFrontOpenSocketEndsWithItsVisitorsWayIn(t *testing.T) {
	required, optional, public := AclTlsRouteModeRequired, AclTlsRouteModeOptional, AclTlsRouteModePublic
	invites := []string{"guest@example.com"}
	memberId := NewId()
	for _, test := range []struct {
		name     string
		audience protocol.AclAudience
		mode     AclTlsRouteMode
		signedIn bool
		change   func(fixture *tlsFrontFixture)
		ends     bool
	}{
		{name: "an invitation taken back", audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, mode: required, signedIn: true, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: required}}, []string{"other@example.com"})
			}},
		{name: "an invitation taken back on an optional route", audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, mode: optional, signedIn: true, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: optional}}, []string{"other@example.com"})
			}},
		{name: "a public route made required", audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, mode: public, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: required}}, invites)
			}},
		{name: "a member removed", audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, mode: required, signedIn: true, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.stateLock.Lock()
				defer fixture.policy.stateLock.Unlock()
				delete(fixture.policy.members, memberId)
			}},
		{name: "a public name now for members", audience: protocol.AclAudience_ACL_AUDIENCE_PUBLIC, mode: required, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			}},
		{name: "a sign-in that ended", audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, mode: required, signedIn: true, ends: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.clock.advance(fixture.settings.SessionLifetime)
			}},
		{name: "a required route made public", audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, mode: required, signedIn: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: public}}, invites)
			}},
		{name: "another route's change", audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, mode: required, signedIn: true,
			change: func(fixture *tlsFrontFixture) {
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: required}, {Prefix: "/elsewhere", Mode: public}}, invites)
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
				grant := fixture.policy.setGrant(test.audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
				grant.OpenRoutes = true
				fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: test.mode}}, invites)
				fixture.policy.members[memberId] = true
			})
			session := ""
			switch {
			case !test.signedIn:
			case test.audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
				session = fixture.sealSession(t, memberId)
			default:
				session = fixture.sealAccountSession(t, NewId(), test.audience)
			}
			conn, reader := tlsRecheckTestSocket(t, fixture, "/socket", session)
			for range 3 {
				fixture.clock.advance(fixture.settings.AudienceRecheckInterval)
				if !tlsRecheckTestEchoes(conn, reader) {
					t.Fatal("ended with nothing changed")
				}
			}
			test.change(fixture)
			fixture.clock.advance(fixture.settings.AudienceRecheckInterval)
			if echoes := tlsRecheckTestEchoes(conn, reader); echoes == test.ends {
				t.Errorf("goes on: %t", echoes)
			}
		})
	}
}

// A raw connection open on a public name ends once the name asks a link's certificate.
func TestTlsFrontOpenRawConnectionEndsWithItsWayIn(t *testing.T) {
	fixture := newTlsRawFixture(t, protocol.AclAudience_ACL_AUDIENCE_PUBLIC, nil, nil)
	conn, err := fixture.dialTls(tlsFrontTestClientConfig("mqtt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// the first echo says that the connection is through, so its check is armed
		if echo, err := tlsRawTestEcho(conn, "hello"); err != nil || echo != "hello" {
			t.Fatalf("%q %v", echo, err)
		}
		fixture.clock.advance(fixture.settings.AudienceRecheckInterval)
	}
	_, pin := tlsRawTestClientCertificate(t)
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_LINK, protocol.AclAppMode_ACL_APP_MODE_RAW, pin)
	fixture.clock.advance(fixture.settings.AudienceRecheckInterval)
	if echo, err := tlsRawTestEcho(conn, "hello"); err == nil {
		t.Errorf("goes on: %q", echo)
	}
}

// A request that ended leaves no check behind.
func TestTlsFrontRecheckEndsWithItsRequest(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		// no other timer of the front takes this long
		fixture.settings.AudienceRecheckInterval = 11 * time.Second
	})
	conn, reader := tlsRecheckTestSocket(t, fixture, "/socket", "")
	if count, _ := fixture.clock.armed(fixture.settings.AudienceRecheckInterval); count != 1 {
		t.Errorf("%d checks of one socket", count)
	}
	conn.CloseWrite()
	io.Copy(io.Discard, reader)
	conn.Close()
	guard := time.Now().Add(tlsFrontTestGuard)
	for {
		count, _ := fixture.clock.armed(fixture.settings.AudienceRecheckInterval)
		if count == 0 {
			return
		}
		if guard.Before(time.Now()) {
			t.Fatalf("%d checks after its end", count)
		}
		time.Sleep(time.Millisecond)
	}
}
