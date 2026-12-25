//go:build !sidecar_http && !ios_extension && !js

package sidecar

// A dial to a listener on a paired island.

import (
	"errors"
	"testing"
)

// The dialer of a device paired with the listener's island (§9.9's Pairing): it blinds under its own island's K_sock,
// or holds none, so its Find carries the token path the paired device's reach answer gave and no other, and it asks no
// listen grant, which it cannot read.
func TestSocketDialGoesByThePairedDevicesTokenPath(t *testing.T) {
	listener := newTestDialListener("island")
	for _, c := range []struct {
		name string
		ring *SocketKeyRing
	}{
		{name: "another K_sock", ring: newTestSocketRing(t, "another island", "", 0)},
		{name: "no K_sock"},
	} {
		fixture := newTestDialFixture(t, listener)
		fixture.policy.listen = map[Id]bool{}
		fixture.service.answers = [][]*testDialListener{{listener}}
		fixture.dialer.ring = c.ring
		fixture.dialer.listenerSidecarId = &listener.signer.sidecarId
		fixture.dialer.skipListenGrant = true
		token, err := socketPairedToken(&PairReach{Sockets: []*PairReachSocket{{Name: testDialName, TokenPaths: [][]byte{fixture.nameToken}}}}, testDialName)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		fixture.dialer.pairedToken = token
		conn, err := fixture.dial(testDialName)
		if err != nil {
			t.Fatalf("%s: the paired device's listener was not reached: %v", c.name, err)
		}
		conn.Close()
		if finds := fixture.service.findArgs(); len(finds) != 1 || string(finds[0].NameToken) != string(fixture.nameToken) || finds[0].Name != "" {
			t.Errorf("%s: the Find does not carry the reach answer's token path alone", c.name)
		}
	}
}

// A name the reach answer does not list, a listed one with no path, and a path of another length than the name's have no
// listener, all alike.
func TestSocketPairedTokenIsTheReachAnswersAlone(t *testing.T) {
	path := make([]byte, 2*socketTokenByteCount)
	path[0] = 1
	for _, c := range []struct {
		name   string
		reach  *PairReach
		listed bool
	}{
		{name: "nothing listed", reach: &PairReach{}},
		{name: "another name", reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/other", TokenPaths: [][]byte{path}}}}},
		{name: "no path", reach: &PairReach{Sockets: []*PairReachSocket{nil, {Name: "app/demo"}}}},
		{name: "a short path", reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/demo", TokenPaths: [][]byte{path[:socketTokenByteCount]}}}}},
		{name: "the name", listed: true, reach: &PairReach{Sockets: []*PairReachSocket{{Name: "app/demo", TokenPaths: [][]byte{path, {9}}}}}},
	} {
		token, err := socketPairedToken(c.reach, "App/Demo")
		if c.listed {
			if err != nil || string(token) != string(path) {
				t.Errorf("%s: %v", c.name, err)
			}
		} else if token != nil || !errors.Is(err, ErrSocketNoListener) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
