//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A network on which every request ends with err.
type testStoreAwayTransport struct {
	err error
}

func (self testStoreAwayTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, self.err
}

// A question that lets nothing go on takes a request that got nowhere for no answer in a browser too, though a page notes each failed
// request alike, and takes a refusal for one on every build. The errors are what the store's own client makes of them.
func TestStoreMayBeSilent(t *testing.T) {
	away := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	for _, c := range []struct {
		name string
		// what the store's and the api's requests end with, nil for an answer
		storeErr, tokenErr error
		want               bool
	}{
		{name: "no way to the store", storeErr: away, want: true},
		{name: "no way to the api for a token", tokenErr: sidecarApiUnanswered{error: away}, want: true},
		{name: "the store refuses"},
		{name: "the api refuses a token", tokenErr: &SidecarApiError{Status: http.StatusForbidden}},
	} {
		test := newEvsTestClient(t, evsRefusingHandler(t, http.StatusForbidden, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}, nil), newEvsTestStore(t))
		if c.storeErr != nil {
			test.client.http.transport = wrapSidecarApiTransport(testStoreAwayTransport{err: c.storeErr})
		}
		if c.tokenErr != nil {
			test.client.http.serviceToken = func(ctx context.Context, audience string, scopes []string) (string, error) { return "", c.tokenErr }
		}
		var noted error
		got, err := askStoreJudged(t.Context(), newHarnessTestClock(), time.Minute, func(ctx context.Context) error {
			_, err := test.client.Repo(evsTestId("repo")).ListRefs(ctx, &EvsListRefsArgs{})
			return err
		}, func(operation context.Context, answers *storeAnswers, err error) bool {
			noted = answers.refused()
			return storeMayBeSilent(operation, answers, err)
		})
		if err == nil || got != c.want {
			t.Errorf("%s: silent %t, with %v noted: %v", c.name, got, noted, err)
		}
	}
}
