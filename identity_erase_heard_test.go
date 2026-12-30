//go:build !js && !ios_extension

package sidecar

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The api of a testEnrollWorld, whose label route is answered by status and code. Status 0 is a server that can't be
// reached.
type testDeletionApi struct {
	*testEnrollApi
	answerLock sync.Mutex
	status     int
	code       string
	// the bearer of each label request
	asked []string
}

func (self *testDeletionApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/sidecar/label" {
		return self.testEnrollApi.RoundTrip(request)
	}
	self.answerLock.Lock()
	defer self.answerLock.Unlock()
	self.asked = append(self.asked, strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
	switch self.status {
	case 0:
		return nil, errors.New("no route to the synthetic server")
	case http.StatusOK:
		return testApiAnswer(http.StatusOK, &SidecarLabel{NetworkId: self.networkId, Label: "synthetic"})
	}
	return testApiAnswer(self.status, map[string]string{"error": "synthetic refusal", "code": self.code})
}

// Sets the next answers and forgets what was asked.
func (self *testDeletionApi) answers(status int, code string) {
	self.answerLock.Lock()
	defer self.answerLock.Unlock()
	self.status, self.code, self.asked = status, code, nil
}

func (self *testDeletionApi) askedWith() []string {
	self.answerLock.Lock()
	defer self.answerLock.Unlock()
	return slices.Clone(self.asked)
}

// Every answer but network_deleted, for a network that stays.
var testDeletionRefusals = []struct {
	status int
	code   string
	want   error
}{
	{status: http.StatusOK, code: "", want: ErrSidecarAccountStands},
	{status: http.StatusUnauthorized, code: "", want: ErrSidecarAccountStands},
	{status: http.StatusUnauthorized, code: "session_revoked", want: ErrSidecarAccountStands},
	{status: http.StatusForbidden, code: SidecarApiCodeNetworkDeleted, want: ErrSidecarAccountStands},
	{status: http.StatusNotFound, code: "", want: ErrSidecarAccountStands},
	{status: http.StatusTooManyRequests, code: "", want: ErrSidecarDeletionUnheard},
	{status: http.StatusServiceUnavailable, code: "", want: ErrSidecarDeletionUnheard},
	{status: 0, code: "", want: ErrSidecarDeletionUnheard},
}

// The network this computer is in counts as deleted only by the server's answer to this computer's own token or to the
// caller's sign-in, whatever the caller says; and the question itself changes nothing.
func TestOnlyTheServerSaysThatAnAccountIsGone(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	api := &testDeletionApi{testEnrollApi: world.api}
	world.sidecar.sidecarApi.setTransport(api)
	own := world.sidecar.sidecarApi.currentByJwt()
	signIn := testClientTokenOf(world.networkId, NewId())
	for _, vector := range testDeletionRefusals {
		api.answers(vector.status, vector.code)
		if err := world.sidecar.HearNetworkDeleted(t.Context(), world.networkId, signIn); !errors.Is(err, vector.want) {
			t.Fatalf("%d %q: %v", vector.status, vector.code, err)
		}
		want := []string{own, signIn}
		if errors.Is(vector.want, ErrSidecarDeletionUnheard) {
			// a server that doesn't answer isn't asked again
			want = want[:1]
		}
		if asked := api.askedWith(); !slices.Equal(asked, want) {
			t.Fatalf("%d %q: asked with %d tokens, want this computer's first and then the caller's", vector.status, vector.code, len(asked))
		}
	}
	// a sign-in to another network is never sent
	api.answers(http.StatusUnauthorized, "")
	if err := world.sidecar.HearNetworkDeleted(t.Context(), world.networkId, testClientTokenOf(NewId(), NewId())); !errors.Is(err, ErrSidecarAccountStands) || !slices.Equal(api.askedWith(), []string{own}) {
		t.Fatalf("another network's sign-in: %v, %d asked", err, len(api.askedWith()))
	}
	world.assertOwn(t, true)
	if status := world.sidecar.Status(); status.State != SidecarStateOnline || world.instance.networkErasePending(world.networkId) {
		t.Fatalf("after the questions: %+v", status)
	}

	api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
	if err := world.sidecar.HearNetworkDeleted(t.Context(), world.networkId, ""); err != nil || !slices.Equal(api.askedWith(), []string{own}) {
		t.Fatalf("a deleted account: %v, %d asked", err, len(api.askedWith()))
	}
	world.assertOwn(t, true)

	// heard before, it needs no second answer
	manager := world.sidecar.runningGeneration().tokenManager.Load()
	manager.end(SidecarReasonNetworkDeleted)
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.Reason == SidecarReasonNetworkDeleted })
	api.answers(0, "")
	if err := world.sidecar.HearNetworkDeleted(t.Context(), world.networkId, ""); err != nil || len(api.askedWith()) != 0 {
		t.Fatalf("heard before, then offline: %v, %d asked", err, len(api.askedWith()))
	}

	world.log.stateLock.Lock()
	defer world.log.stateLock.Unlock()
	for _, line := range world.log.lines {
		if strings.Contains(line, own) || strings.Contains(line, signIn) {
			t.Fatal("a log line holds a token")
		}
	}
}

// What is kept of a network this computer isn't in goes only by the server's answer to the caller's sign-in. Where
// nothing is kept there is nothing to ask, and a network another Sidecar of the instance is in is none of this one's.
func TestANetworkThisComputerIsNotInNeedsTheServersWordToo(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	waiting := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(newTestSidecarPlatform()))
	api := &testDeletionApi{testEnrollApi: world.api}
	waiting.sidecarApi.setTransport(api)
	hear := func(networkId Id, byJwt string) error {
		return waiting.HearNetworkDeleted(t.Context(), networkId, byJwt)
	}

	api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
	if err := hear(NewId(), ""); err != nil || len(api.askedWith()) != 0 {
		t.Fatalf("a network of which nothing is kept: %v, %d asked", err, len(api.askedWith()))
	}
	if err := hear(world.networkId, testClientTokenOf(world.networkId, NewId())); !errors.Is(err, ErrSidecarEraseOtherNetwork) || len(api.askedWith()) != 0 {
		t.Fatalf("a network another Sidecar is in: %v, %d asked", err, len(api.askedWith()))
	}

	// what each place keeps is enough for the question
	places := map[string]func(networkId Id) string{
		"keys":  func(networkId Id) string { return networkFilePath(networkId, "kept/file") },
		"store": func(networkId Id) string { return "store/" + networkId.String() + "/seg/object" },
		"moved store": func(networkId Id) string {
			return "store/" + StorageStoreDirectoryName(networkId, make([]byte, 32)) + "/seg/object"
		},
		"tls":    func(networkId Id) string { return "tls/" + networkId.String() + "/client.pem" },
		"bridge": func(networkId Id) string { return "bridge/" + networkId.String() + "/posture" },
		"bridge of its own store": func(networkId Id) string {
			return "bridge/" + networkId.String() + "-island-0011223344556677/posture"
		},
	}
	for name, place := range places {
		networkId := NewId()
		file := filepath.Join(world.directory, filepath.FromSlash(place(networkId)))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
		for _, byJwt := range []string{"", "no token", testClientTokenOf(NewId(), NewId())} {
			if err := hear(networkId, byJwt); !errors.Is(err, ErrSidecarDeletionNoSignIn) || len(api.askedWith()) != 0 {
				t.Fatalf("%s, no sign-in to it: %v, %d asked", name, err, len(api.askedWith()))
			}
		}
		signIn := testClientTokenOf(networkId, NewId())
		for _, vector := range testDeletionRefusals {
			api.answers(vector.status, vector.code)
			if err := hear(networkId, signIn); !errors.Is(err, vector.want) || !slices.Equal(api.askedWith(), []string{signIn}) {
				t.Fatalf("%s, %d %q: %v, %d asked", name, vector.status, vector.code, err, len(api.askedWith()))
			}
		}
		api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
		if err := hear(networkId, signIn); err != nil {
			t.Fatalf("%s, a deleted account: %v", name, err)
		}
		if _, err := os.Stat(file); err != nil {
			t.Fatalf("%s: the question took what is kept: %v", name, err)
		}
	}
}
