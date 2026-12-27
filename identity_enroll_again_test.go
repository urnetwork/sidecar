//go:build !sidecar_http && !js

package sidecar

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

// An enrollment's world whose tries follow one another at once.
func newTestAskAgainWorld(t *testing.T) *testEnrollWorld {
	t.Helper()
	world := newTestEnrollWorld(t)
	world.sidecar.settings.Bundle.RetryInterval = time.Millisecond
	world.sidecar.settings.Bundle.RetryMaxInterval = time.Millisecond
	return world
}

// The bodies posted to path, in order.
func (self *testEnrollApi) bodiesOf(path string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bodies := []string{}
	for i, requested := range self.paths {
		if requested == path {
			bodies = append(bodies, string(self.bodies[i]))
		}
	}
	return bodies
}

// §7.8: a single-use key is spent at the mint, so a first enrollment whose mint or bind, or both, got no answer asks
// each again as it was sent and enrolls the one client the first mint made. It removes none.
func TestAFirstEnrollmentGoesOnAfterALostAnswer(t *testing.T) {
	for _, c := range []struct {
		name     string
		loseMint bool
		loseBind bool
	}{
		{name: "the mint's", loseMint: true},
		{name: "the bind's", loseBind: true},
		{name: "both", loseMint: true, loseBind: true},
	} {
		world := newTestAskAgainWorld(t)
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.loseEnrollReply = c.loseMint
			world.api.loseBindReply = c.loseBind
		}()
		if err := world.enroll(t.Context()); err != nil {
			t.Errorf("%s answer was lost and the device is out: %v", c.name, err)
			continue
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		for path, lost := range map[string]bool{"/network/enroll": c.loseMint, "/sidecar/bind": c.loseBind} {
			want := 1
			if lost {
				want = 2
			}
			bodies := world.api.bodiesOf(path)
			if len(bodies) != want || len(slices.Compact(bodies)) != 1 {
				t.Errorf("%s: %s was asked %d times, not %d with the same bytes", c.name, path, len(bodies), want)
			}
		}
		world.api.stateLock.Lock()
		clients, removed := slices.Clone(world.api.clients), slices.Clone(world.api.removed)
		world.api.stateLock.Unlock()
		if len(clients) != 1 || len(removed) != 0 || world.sidecar.Identity().ClientId != clients[0] {
			t.Errorf("%s: %d clients made and %d removed", c.name, len(clients), len(removed))
		}
	}
}

// An api that goes on not answering ends the enrollment at its bound with nothing kept, and with the client it minted
// removed. An answer ends it at once: a limiter's 429 at the mint, whose wait is the person's, and any other refusal.
func TestAFirstEnrollmentStopsAskingAtItsBound(t *testing.T) {
	for _, c := range []struct {
		name    string
		enroll  *testApiRefusal
		bind    *testApiRefusal
		again   bool
		removed int
	}{
		{name: "no mint", enroll: &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}, again: true},
		{name: "a limited mint", enroll: &testApiRefusal{status: http.StatusTooManyRequests, code: "rate_limited"}},
		{name: "a refused mint", enroll: &testApiRefusal{status: http.StatusUnauthorized, code: "auth_key_invalid"}},
		{name: "no bind", bind: &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}, again: true, removed: 1},
		{name: "a refused bind", bind: &testApiRefusal{status: http.StatusConflict, code: "generation_conflict"}, removed: 1},
	} {
		world := newTestAskAgainWorld(t)
		world.sidecar.settings.Bundle.AskTimeout = 30 * time.Millisecond
		path := "/network/enroll"
		if c.bind != nil {
			path = "/sidecar/bind"
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.enrollRefusal, world.api.bindRefusal = c.enroll, c.bind
		}()
		before := backendSnapshot(t, world.backend)
		err := world.enroll(t.Context())
		var enrollErr *SidecarEnrollError
		var apiErr *SidecarApiError
		if !errors.As(err, &enrollErr) && !errors.As(err, &apiErr) {
			t.Errorf("%s: %v", c.name, err)
		}
		if asked := len(world.api.bodiesOf(path)); (1 < asked) != c.again {
			t.Errorf("%s: asked %d times", c.name, asked)
		}
		if removed := world.api.removedSoFar(); len(removed) != c.removed {
			t.Errorf("%s: %d clients removed", c.name, len(removed))
		}
		if after := backendSnapshot(t, world.backend); !snapshotsEqual(before, after) {
			t.Errorf("%s: an enrollment that ended left something on disk", c.name)
		}
	}
}
