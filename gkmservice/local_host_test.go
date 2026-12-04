package gkmservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/urnetwork/sidecar"
)

type localGkmTestAuthenticator func(context.Context, string, string) (*sidecar.Principal, error)

func (self localGkmTestAuthenticator) Authenticate(ctx context.Context, audience string, jwt string) (*sidecar.Principal, error) {
	return self(ctx, audience, jwt)
}

func TestGkmEnginePassesAnEmptyBearerToTheLocalAuthenticator(t *testing.T) {
	const pattern = "GET /gkm/reader-key/{sidecar_id}"
	served := 0
	fixture := newGkmFixtureWith(t, func(settings *GkmServiceSettings, deps *GkmEngineDeps) {
		deps.testServes = map[string]func(*GkmEngine, *GkmRequest){
			pattern: func(engine *GkmEngine, request *GkmRequest) {
				served += 1
				request.ReplyBytes(http.StatusOK, nil)
			},
		}
	})
	sidecarId := testId("sidecar")
	repoId := testId("repo")
	fixture.auth.admit(sidecarId, memberDeviceFacts(testId("member")))
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	token := fixture.token(sidecarId, repoScope(repoId, "r"))
	principal, err := fixture.host.Authenticator.Authenticate(t.Context(), GkmAudience, token)
	if err != nil {
		t.Fatal(err)
	}
	type callerKey struct{}
	checks := 0
	fixture.engine.host.Authenticator = localGkmTestAuthenticator(func(ctx context.Context, audience string, jwt string) (*sidecar.Principal, error) {
		checks += 1
		if jwt != "" || audience != GkmAudience || ctx.Value(callerKey{}) != principal {
			return nil, sidecar.ErrAuthenticationRefused
		}
		return principal, nil
	})
	path := "/gkm/reader-key/" + sidecar.EvsKeyId(sidecarId)
	ctx := context.WithValue(t.Context(), callerKey{}, principal)
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	recorder := httptest.NewRecorder()
	fixture.engine.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || checks != 1 || served != 1 {
		t.Fatalf("context authenticated request returned %d, %d checks, %d route calls", recorder.Code, checks, served)
	}

	request = httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer ")
	recorder = httptest.NewRecorder()
	fixture.engine.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || checks != 1 || served != 1 {
		t.Fatalf("malformed bearer returned %d, %d checks, %d route calls", recorder.Code, checks, served)
	}
}
