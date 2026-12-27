//go:build !sidecar_http && !ios_extension && ((linux && !android) || (darwin && !ios)) && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/protocol"
)

// A new folder by its name without links: the front follows none, and a Mac's own temporary folder is named through one.
func testTlsVisitorStateDirectory(t *testing.T) string {
	t.Helper()
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// Whether every folder above path belongs to this user or to root and nobody else writes to it, but for root's own sticky
// ones: the front keeps no private file below any other.
func testTlsVisitorAncestorsProtected(t *testing.T, path string) bool {
	t.Helper()
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		var info unix.Stat_t
		if err := unix.Lstat(parent, &info); err != nil {
			t.Fatal(err)
		}
		if info.Uid != 0 && info.Uid != uint32(os.Geteuid()) || info.Mode&0022 != 0 && (info.Uid != 0 || info.Mode&unix.S_ISVTX == 0) {
			return false
		}
		if parent == filepath.Dir(parent) {
			return true
		}
	}
}

// Only the publisher's real private directory can enable desktop delivery. The ordinary suite also runs
// on volumes without enforced ownership. There it must prove refusal through the same entry point.
func TestTlsVisitorPrivateFileHandoff(t *testing.T) {
	state := testTlsVisitorStateDirectory(t)
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	supported := tlsVisitorPrivateVolume(int(root.Fd())) && testTlsVisitorAncestorsProtected(t, state)
	root.Close()
	networkId := NewId()
	directory := filepath.Join(state, "tls", networkId.String())
	secrets := newTlsFrontTestSecrets()
	start := func() *tlsFrontFixture {
		t.Helper()
		return newTlsVisitorTokenFixture(t, func(fixture *tlsFrontFixture) {
			fixture.networkId = networkId
			fixture.secrets = secrets
			fixture.visitorTokenDirectory = directory
		})
	}
	fixture := start()
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	client := fixture.httpClient(tlsAlpnHttp11)
	if !supported {
		tlsVisitorAssertNoDelivery(t, fixture, session)
		if _, err := os.Lstat(filepath.Join(state, "tls")); !os.IsNotExist(err) {
			t.Fatal("created a private subtree on a volume without ownership or under a folder others may write to")
		}
		t.Log("Private desktop publication refused here. Positive receipt requires local enforced ownership and parent folders that only their owner writes to.")
		return
	}
	service := &TlsVisitorService{Directory: directory, Name: tlsFrontTestName, LocalAddress: fixture.target.LocalAddress, Origin: tlsFrontTestOrigin}
	first := fixture.serviceToken(t, client, "/x", session)
	now := fixture.clock.Now()
	claims, err := service.VerifyVisitorToken(first, now)
	if err != nil || claims.ClientId != "" || claims.Audience != service.Origin || claims.Route != "required" {
		t.Fatal("the independent service refused a signed-in browser")
	}
	digest := sha256.Sum256([]byte(service.Name + "\x00" + service.LocalAddress + "\x00" + service.Origin))
	dir := filepath.Join(directory, "visitor-v1", hex.EncodeToString(digest[:]))
	path := filepath.Join(dir, "current")
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 80 || !bytes.Equal(data[:32], digest[:]) {
		t.Fatal("the service did not receive a correctly scoped v1 generation")
	}
	defer clear(data)
	parts := strings.Split(first, ".")
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !bytes.Contains(header, []byte(base64.RawURLEncoding.EncodeToString(data[32:48]))) {
		t.Fatal("the service key id did not match")
	}
	mac := hmac.New(sha256.New, data[48:])
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if parts[2] != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatal("an independent service could not authenticate the compact token")
	}
	for _, change := range []func(*TlsVisitorService){
		func(other *TlsVisitorService) { other.Name = "tls/443/other" },
		func(other *TlsVisitorService) { other.LocalAddress = "127.0.0.1:8081" },
		func(other *TlsVisitorService) { other.Origin = "https://other.example" },
		func(other *TlsVisitorService) { other.Directory = filepath.Join(state, "tls", NewId().String()) },
	} {
		other := *service
		change(&other)
		if _, err := other.VerifyVisitorToken(first, now); err == nil {
			t.Fatal("a different service read this generation")
		}
	}
	competing := start()
	tlsVisitorAssertNoDelivery(t, competing, session)
	competing.front.Close()
	if _, err := service.VerifyVisitorToken(first, now); err != nil {
		t.Fatal("a competing publisher invalidated the current service")
	}
	fixture.front.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the generation remained after close")
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.VerifyVisitorToken(first, now); err == nil {
		t.Fatal("an unlocked copy of a previous generation was accepted")
	}
	restarted := start()
	next := restarted.serviceToken(t, restarted.httpClient(tlsAlpnHttp11), "/x", session)
	if _, err := service.VerifyVisitorToken(next, now); err != nil || next == first {
		t.Fatal("the restarted front failed to replace a stale generation")
	}
	if _, err := service.VerifyVisitorToken(first, now); err == nil {
		t.Fatal("a stale reader accepted the retired token")
	}
	restarted.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_PUBLIC, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	(&sidecarTlsPublishEndpoint{front: restarted.front}).refreshVisitorGrant()
	if _, err := service.VerifyVisitorToken(next, now); err == nil {
		t.Fatal("the retired grant still delivered a live generation")
	}
	restarted.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	(&sidecarTlsPublishEndpoint{front: restarted.front}).refreshVisitorGrant()
	next = restarted.serviceToken(t, restarted.httpClient(tlsAlpnHttp11), "/x", session)
	if _, err := service.VerifyVisitorToken(next, now); err != nil {
		t.Fatal("the replacement grant did not deliver a new generation")
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := service.VerifyVisitorToken(next, now); err == nil {
		t.Fatal("unsafe file permissions were accepted")
	}
	tlsVisitorAssertNoDelivery(t, restarted, session)
	t.Log("Verified private delivery, independent proof, isolation, competing writers, rotation, stale reader and unsafe mode refusal.")
}

// A substituted directory never becomes a delivery path, even if the target is private and owned by us.
func TestTlsVisitorPrivateFileRefusesLinks(t *testing.T) {
	state := testTlsVisitorStateDirectory(t)
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	trap := t.TempDir()
	if err := os.Chmod(trap, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(trap, filepath.Join(state, "tls")); err != nil {
		t.Fatal(err)
	}
	fixture := newTlsVisitorTokenFixture(t, func(fixture *tlsFrontFixture) {
		fixture.visitorTokenDirectory = filepath.Join(state, "tls", fixture.networkId.String())
	})
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	tlsVisitorAssertNoDelivery(t, fixture, session)
	if entries, err := os.ReadDir(trap); err != nil || len(entries) != 0 {
		t.Fatal("a substituted directory received a handoff")
	}
}
