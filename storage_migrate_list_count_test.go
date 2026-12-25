//go:build !ios_extension && !sidecar_http

package sidecar

// How often a move asks again for a listing that cannot be answered for now.

import (
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A move lists a store's objects under one retry count, whether evs or the token exchange says it cannot answer for
// now: a read's own tries within each of the listing's would ask four times as often and as long.
func TestStorageMigrateListAsksUnderOneCount(t *testing.T) {
	for _, row := range []struct {
		name    string
		answers []*evsTestExchangeAnswer
		status  int
	}{
		{name: "the token exchange", answers: []*evsTestExchangeAnswer{evsTestExchangeRefusedForGood(http.StatusServiceUnavailable, "temporarily_unavailable")}},
		{name: "evs", status: http.StatusServiceUnavailable},
	} {
		requests := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requests += 1
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE})
			writer.WriteHeader(row.status)
			writer.Write(body)
		}), newEvsTestStore(t))
		repoId := evsTestId("repo")
		asks := func() int { return requests }
		if row.answers != nil {
			asks = newEvsTestExchange(t, test.client, evsRepoScope(repoId, evsScopeAdmin), row.answers...).count
		}
		err := storageMigrateListObjects(t.Context(), test.client, repoId, func(*protocol.EvsListedObject) error { return nil })
		if want := 1 + test.client.settings.PushRetryCount; err == nil || asks() != want {
			t.Errorf("%s was asked %d times, not %d: %v", row.name, asks(), want, err)
		}
	}
}
