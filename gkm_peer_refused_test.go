//go:build !sidecar_http

package sidecar

// A holder that refuses a peer whose admission it has not read yet.

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// A holder that answers every request 401.
type gkmTestRefusingHolder struct {
	requests int
}

// Counts the request and answers 401.
func (self *gkmTestRefusingHolder) RoundTrip(request *http.Request) (*http.Response, error) {
	self.requests += 1
	return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
}

// A state that lists readers for every repo.
type gkmTestReadersView struct {
	GkmAuthView
	readers []Id
}

// The same readers for every repo.
func (self *gkmTestReadersView) RepoReaders(repoId Id) []Id {
	return self.readers
}

// A holder's gate can stand behind the log it serves for a moment, and then refuses the peer that has just read its own
// admission there. No token mends that and none is asked for again, but time does: the device asks the repo's key again
// where its state lists it as a reader, and takes the refusal as one where it does not.
func TestAHoldersRefusalOfAPeerItAdmittedIsNoAnswer(t *testing.T) {
	holder := &gkmTestRefusingHolder{}
	api, err := NewGkmApi(&GkmApiArgs{GkmUrl: StorageServiceUrl, Transport: holder, PeerAuthenticated: true})
	if err != nil {
		t.Fatal(err)
	}
	sidecarId, repoId := NewId(), NewId()
	api.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleRead}})
	_, refusal := api.LatestGroupForm(t.Context(), repoId)
	if !errors.Is(refusal, ErrGkmTokenRefused) || !errors.Is(refusal, errGkmPeerRefused) || holder.requests != 1 {
		t.Fatalf("a holder's 401 after %d requests: %v", holder.requests, refusal)
	}

	client := &GkmGroupClient{args: &GkmGroupClientArgs{SidecarId: sidecarId}}
	reader, stranger := &gkmTestReadersView{readers: []Id{NewId(), sidecarId}}, &gkmTestReadersView{readers: []Id{NewId()}}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, judged := range []struct {
		ctx        context.Context
		state      GkmAuthView
		err        error
		unanswered bool
	}{
		{ctx: t.Context(), state: reader, err: refusal, unanswered: true},
		{ctx: t.Context(), state: reader, err: &GkmError{Status: http.StatusForbidden}, unanswered: true},
		{ctx: t.Context(), state: stranger, err: refusal, unanswered: false},
		{ctx: t.Context(), state: stranger, err: &GkmError{Status: http.StatusForbidden}, unanswered: false},
		// a token that api's gkm refused for good, and a read that succeeded
		{ctx: t.Context(), state: reader, err: ErrGkmTokenRefused, unanswered: false},
		{ctx: t.Context(), state: reader, err: nil, unanswered: false},
		{ctx: ended, state: reader, err: refusal, unanswered: false},
	} {
		if unanswered := client.repoUnanswered(judged.ctx, judged.state, repoId, judged.err); unanswered != judged.unanswered {
			t.Errorf("%v, for a reader %t: asked again %t", judged.err, judged.state == reader, unanswered)
		}
	}
}
