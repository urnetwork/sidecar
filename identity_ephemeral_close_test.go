//go:build !sidecar_http && !js

package sidecar

// An ephemeral sidecar's end at the platform (identity_ephemeral_close.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// testEnrollApi for an ephemeral auth key: the mint answers its close capability, and the close route keeps what it got.
type testEphemeralApi struct {
	*testEnrollApi
	capability string

	closes  []string
	bearers []string
}

// Keeps a close and its bearer, and adds the close capability to the enrollment's answer.
func (self *testEphemeralApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == "/sidecar/close" {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		request.Body.Close()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closes = append(self.closes, request.Header.Get("Content-Type")+" "+string(body))
		self.bearers = append(self.bearers, request.Header.Get("Authorization"))
		return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	}
	response, err := self.testEnrollApi.RoundTrip(request)
	if err != nil || request.URL.Path != "/network/enroll" || response.StatusCode != http.StatusOK {
		return response, err
	}
	defer response.Body.Close()
	answer := map[string]any{}
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		return nil, err
	}
	answer["close"] = self.capability
	body, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

// The closes posted so far, and the bearers they came with.
func (self *testEphemeralApi) closed() ([]string, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.closes), slices.Clone(self.bearers)
}

// START-3: an ephemeral sidecar's end gives its client back at once, with the capability alone and once. One whose state
// outlives it keeps its client, whatever key it came from, and neither says the capability in its log.
func TestEphemeralSidecarEndsItsClient(t *testing.T) {
	const capability = "synthetic-close-capability"
	for _, ephemeral := range []bool{true, false} {
		world := newTestEnrollWorld(t)
		api := &testEphemeralApi{testEnrollApi: world.api, capability: capability}
		world.sidecar.sidecarApi.setTransport(api)
		if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: ephemeral}); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		if closes, _ := api.closed(); len(closes) != 0 {
			t.Errorf("ephemeral %t: the client was ended while its sidecar ran", ephemeral)
		}
		if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
		if closes, _ := api.closed(); len(closes) != 0 {
			t.Errorf("ephemeral %t: closing the sidecar ended its client before its host said so", ephemeral)
		}
		for range 2 {
			if err := world.sidecar.EndEphemeralClient(context.Background()); err != nil {
				t.Fatalf("ephemeral %t: %v", ephemeral, err)
			}
		}
		want := []string{}
		if ephemeral {
			want = append(want, "text/plain "+capability)
		}
		if closes, bearers := api.closed(); !slices.Equal(closes, want) || strings.Join(bearers, "") != "" {
			t.Errorf("ephemeral %t: %d requests ended the client, want %d, with the bearers %q", ephemeral, len(closes), len(want), bearers)
		}
		if strings.Contains(world.log.text(), capability) {
			t.Errorf("ephemeral %t: the log holds the close capability", ephemeral)
		}
	}
}

// A client that api refused is gone, and its ephemeral sidecar enrolls again as its next generation: the end gives back the
// client that runs, by that client's own capability.
func TestAReenrolledEphemeralSidecarEndsItsNewClient(t *testing.T) {
	const first, second = "synthetic-first-capability", "synthetic-second-capability"
	world := newTestEnrollWorld(t)
	api := &testEphemeralApi{testEnrollApi: world.api, capability: first}
	world.sidecar.sidecarApi.setTransport(api)
	if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true}); err != nil {
		t.Fatal(err)
	}
	world.platform.awaitOpened(t, 1)
	for {
		// the client opens before its generation is published
		number, changed := world.sidecar.runningGenerationNumber.Get()
		if number == 1 {
			break
		}
		<-changed
	}
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	api.capability = second
	if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true}); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 2))
	if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.EndEphemeralClient(context.Background()); err != nil {
		t.Fatal(err)
	}
	if closes, _ := api.closed(); !slices.Equal(closes, []string{"text/plain " + second}) {
		t.Errorf("the end posted %q", closes)
	}
}
