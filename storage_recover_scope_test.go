//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"net/http"
	"slices"
	"testing"
)

// A device that brings a repo back asks for nothing but an admin's scope, for its read of what the store has too.
func TestStorageRecoverReseedAsksForAnAdminScopeAlone(t *testing.T) {
	repoId := evsTestId("plan")
	asked := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked = append(asked, request.Method+" "+request.URL.Path)
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	// the device mirrors nothing of the repo, so nothing but reads comes of it
	_, err := NewStorageRecoverDeviceRepos(test.client, nil).Reseed(t.Context(), repoId, &EvsReseedArgs{IncidentId: evsTestId("incident").Bytes()})
	if want := "GET /evs/v1/repos/" + evsUrlId(repoId) + "/refs"; len(asked) == 0 || asked[0] != want {
		t.Fatalf("the walk asked %v, want %s first: %v", asked, want, err)
	}
	for _, scopes := range test.tokens.scopes {
		if !slices.Equal(scopes, []string{evsRepoScope(repoId, evsScopeAdmin)}) {
			t.Errorf("the walk asked for a token of %v", scopes)
		}
	}
}
