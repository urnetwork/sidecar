// The boot metadata client is exercised through in-memory HTTP replies, with a synthetic environment and keys.

package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An in-memory transport for the metadata client.
type cloudBootMetadataTestTransport func(*http.Request) (*http.Response, error)

func (self cloudBootMetadataTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// Records how far the client read and whether it released the response.
type cloudBootMetadataTestBody struct {
	*strings.Reader
	readByteCount int
	closed        bool
}

func (self *cloudBootMetadataTestBody) Read(buffer []byte) (int, error) {
	count, err := self.Reader.Read(buffer)
	self.readByteCount += count
	return count, err
}

func (self *cloudBootMetadataTestBody) Close() error {
	self.closed = true
	return nil
}

func cloudBootMetadataTestResponse(status int, header http.Header, body string) (*http.Response, *cloudBootMetadataTestBody) {
	content := &cloudBootMetadataTestBody{Reader: strings.NewReader(body)}
	return &http.Response{StatusCode: status, Header: header, Body: content, ContentLength: -1}, content
}

func cloudBootMetadataTestEnvironment(t *testing.T, environment ...string) {
	t.Helper()
	previous := urEnviron
	urEnviron = func() []string { return environment }
	t.Cleanup(func() { urEnviron = previous })
}

func cloudBootMetadataTestKey(fixture byte) string {
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	return "ur-authkey-" + encoding.EncodeToString(bytes.Repeat([]byte{fixture}, 16)) +
		"-" + encoding.EncodeToString(bytes.Repeat([]byte{fixture + 1}, 32))
}

func TestCloudBootReadsGceInvite(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	key := cloudBootMetadataTestKey(1)
	response, body := cloudBootMetadataTestResponse(http.StatusOK, http.Header{"Metadata-Flavor": {"Google"}}, key+"\n")
	calls := 0
	transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodGet || request.URL.String() != "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ur-invite" ||
			request.Header.Get("Metadata-Flavor") != "Google" || request.Body != nil {
			t.Fatal("the request did not name the GCE invite attribute")
		}
		if _, ok := request.Context().Deadline(); !ok {
			t.Fatal("the metadata exchange has no deadline")
		}
		return response, nil
	})
	invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, nil, transport)
	if err != nil || invite == nil || invite.Bearer() != key || invite.Bundle() != nil {
		t.Fatalf("GCE invite was not decoded: %v", err)
	}
	defer invite.Erase()
	if calls != 1 || !body.closed {
		t.Fatal("the client did not close its only response")
	}
}

func TestCloudBootGceRequiresMetadataFlavor(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	for _, flavors := range [][]string{nil, {"Other"}, {"Google", "Google"}, {"Google, Other"}} {
		response, body := cloudBootMetadataTestResponse(http.StatusOK, http.Header{"Metadata-Flavor": flavors}, cloudBootMetadataTestKey(2))
		transport := cloudBootMetadataTestTransport(func(*http.Request) (*http.Response, error) { return response, nil })
		invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, nil, transport)
		if invite != nil || !errors.Is(err, errCloudBootMetadataResponse) || body.readByteCount != 0 || !body.closed {
			t.Fatalf("untrusted metadata flavor was read: %v", err)
		}
	}
}

func TestCloudBootImdsV2Only(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	key := cloudBootMetadataTestKey(3)
	token := "synthetic-imdsv2+/token=="
	tokenReply, tokenBody := cloudBootMetadataTestResponse(http.StatusOK, nil, token)
	inviteReply, inviteBody := cloudBootMetadataTestResponse(http.StatusOK, nil, key)
	settings := defaultCloudBootMetadataSettings()
	settings.ImdsTokenTtlSeconds = 37
	settings.ImdsTokenMaxByteCount = len(token)
	calls := 0
	transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			if request.Method != http.MethodPut || request.URL.String() != "http://169.254.169.254/latest/api/token" ||
				request.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "37" || request.Header.Get("X-aws-ec2-metadata-token") != "" ||
				request.Body != nil {
				t.Fatal("the first request did not ask for an IMDSv2 session token")
			}
			return tokenReply, nil
		case 2:
			if request.Method != http.MethodGet || request.URL.String() != "http://169.254.169.254/latest/user-data" ||
				request.Header.Get("X-aws-ec2-metadata-token") != token || request.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "" ||
				request.Body != nil || !tokenBody.closed {
				t.Fatal("the user-data request did not carry the exact IMDSv2 token")
			}
			return inviteReply, nil
		default:
			t.Fatal("the client made an unexpected metadata request")
			return nil, errors.New("unexpected metadata request")
		}
	})
	invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootAws, settings, transport)
	if err != nil || invite == nil || invite.Bearer() != key {
		t.Fatalf("IMDSv2 invite was not decoded: %v", err)
	}
	defer invite.Erase()
	if calls != 2 || !inviteBody.closed {
		t.Fatal("the user-data response was not closed")
	}
}

func TestCloudBootImdsV2TokenRefusalDoesNotFallBack(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	settings := defaultCloudBootMetadataSettings()
	settings.ImdsTokenMaxByteCount = 24
	for _, fixture := range []struct {
		status int
		token  string
		want   error
	}{
		{http.StatusForbidden, "a-synthetic-token", errCloudBootMetadataResponse},
		{http.StatusOK, "", errCloudBootMetadataToken},
		{http.StatusOK, "token with a space", errCloudBootMetadataToken},
		{http.StatusOK, "token\r\nInjected: value", errCloudBootMetadataToken},
		{http.StatusOK, strings.Repeat("t", 25), errCloudBootMetadataResponse},
	} {
		response, body := cloudBootMetadataTestResponse(fixture.status, nil, fixture.token)
		calls := 0
		transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
			calls++
			if calls != 1 || request.Method != http.MethodPut || request.URL.Path != "/latest/api/token" {
				t.Fatal("invalid IMDSv2 token triggered another request")
			}
			return response, nil
		})
		invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootAws, settings, transport)
		if invite != nil || !errors.Is(err, fixture.want) || calls != 1 || !body.closed {
			t.Fatalf("invalid IMDSv2 answer was accepted: %v", err)
		}
	}
}

func TestCloudBootMetadataRefusesRedirects(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	settings := defaultCloudBootMetadataSettings()
	clientTransport := newCloudBootMetadataClient(settings, nil).Transport.(*http.Transport)
	if clientTransport.Proxy != nil || clientTransport.MaxResponseHeaderBytes != settings.ResponseHeaderMaxByteCount {
		t.Fatal("the default metadata client must connect directly and bound response headers")
	}
	for _, fixture := range []struct {
		provider  cloudBootProvider
		path      string
		exchanges int
	}{
		{cloudBootGcp, "/computeMetadata/v1/instance/attributes/ur-invite", 1},
		{cloudBootAws, "/latest/api/token", 1},
		{cloudBootAws, "/latest/user-data", 2},
	} {
		calls := 0
		redirect, redirectBody := cloudBootMetadataTestResponse(http.StatusTemporaryRedirect,
			http.Header{"Location": {"http://metadata-redirect.invalid/invite"}}, "")
		transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 && fixture.exchanges == 2 && request.URL.Path == "/latest/api/token" {
				response, _ := cloudBootMetadataTestResponse(http.StatusOK, nil, "synthetic-imdsv2-token")
				return response, nil
			}
			if calls != fixture.exchanges || request.URL.Path != fixture.path {
				t.Fatal("the metadata client followed a redirect")
			}
			return redirect, nil
		})
		invite, err := readCloudBootMetadataInvite(t.Context(), fixture.provider, nil, transport)
		if invite != nil || !errors.Is(err, errCloudBootMetadataResponse) || calls != fixture.exchanges || !redirectBody.closed {
			t.Fatalf("metadata redirect was accepted: %v", err)
		}
	}
}

func TestCloudBootMetadataRefusesInvalidAndPreapprovedKeys(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	key := cloudBootMetadataTestKey(4)
	bundle, err := proto.Marshal(&protocol.AuthKeyBundle{
		Version: 1, GenesisSha256: bytes.Repeat([]byte{1}, 32),
		Head:         &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{2}, 32)},
		DelegationId: bytes.Repeat([]byte{3}, 32), DelegationSigningSeed: bytes.Repeat([]byte{4}, 32),
		DelegationReaderSeed: bytes.Repeat([]byte{5}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bundle)
	preapproved := key + "#" + base64.RawURLEncoding.EncodeToString(bundle)
	parsed, err := sidecar.ParseAuthKey(preapproved, nil)
	if err != nil || parsed.Bundle() == nil {
		t.Fatalf("the pre-approved fixture is invalid: %v", err)
	}
	parsed.Erase()
	for _, value := range []string{"", "urn_synthetic", strings.Replace(key, "ur-authkey-", "ur-invite-", 1),
		key + "\n" + key, "#!/bin/sh\n" + key, base64.StdEncoding.EncodeToString([]byte(key)), preapproved} {
		response, _ := cloudBootMetadataTestResponse(http.StatusOK, http.Header{"Metadata-Flavor": {"Google"}}, value)
		transport := cloudBootMetadataTestTransport(func(*http.Request) (*http.Response, error) { return response, nil })
		invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, nil, transport)
		if invite != nil || !errors.Is(err, errCloudBootMetadataInvite) {
			t.Fatalf("an invalid cloud boot enrollment key was accepted: %v", err)
		}
	}
}

func TestCloudBootRefusesEnvironmentKey(t *testing.T) {
	cloudBootMetadataTestEnvironment(t, "BOOT_TEST_KEY="+cloudBootMetadataTestKey(5))
	transport := cloudBootMetadataTestTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("metadata was requested while the environment held a key")
		return nil, errors.New("unexpected metadata request")
	})
	invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, nil, transport)
	if invite != nil || !errors.Is(err, mcp.ErrHarnessCloudKeyEnvironment) || strings.Contains(err.Error(), "BOOT_TEST_KEY") {
		t.Fatalf("cloud boot did not safely refuse the environment key: %v", err)
	}
}

func TestCloudBootMetadataBoundsTheInviteRead(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	key := cloudBootMetadataTestKey(6)
	settings := defaultCloudBootMetadataSettings()
	settings.AuthKey.MaxByteCount = len(key)
	response, body := cloudBootMetadataTestResponse(http.StatusOK, http.Header{"Metadata-Flavor": {"Google"}}, key+strings.Repeat(" ", 100))
	transport := cloudBootMetadataTestTransport(func(*http.Request) (*http.Response, error) { return response, nil })
	invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, settings, transport)
	if invite != nil || !errors.Is(err, errCloudBootMetadataResponse) || body.readByteCount != len(key)+1 || !body.closed {
		t.Fatalf("oversized metadata used %d bytes: %v", body.readByteCount, err)
	}
}

func TestCloudBootMetadataRefusesCanceledAndFailedRequests(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method == http.MethodPut {
			response, _ := cloudBootMetadataTestResponse(http.StatusOK, nil, "synthetic-imdsv2-token")
			return response, nil
		}
		return nil, errors.New("fixture exposed " + request.Header.Get("X-aws-ec2-metadata-token"))
	})
	invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootProvider("other"), nil, transport)
	if invite != nil || !errors.Is(err, errCloudBootMetadataProvider) || calls != 0 {
		t.Fatalf("the unrecognized provider made %d requests: %v", calls, err)
	}
	invite, err = readCloudBootMetadataInvite(ctx, cloudBootAws, nil, transport)
	if invite != nil || !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("the canceled exchange made %d requests: %v", calls, err)
	}
	invite, err = readCloudBootMetadataInvite(t.Context(), cloudBootAws, nil, transport)
	if invite != nil || !errors.Is(err, errCloudBootMetadataRead) || strings.Contains(err.Error(), "synthetic-imdsv2-token") || calls != 2 {
		t.Fatalf("the failed user-data request returned an unsafe error: %v", err)
	}
}

func TestCloudBootMetadataReadsFreshInviteOnEachCall(t *testing.T) {
	cloudBootMetadataTestEnvironment(t)
	calls := 0
	transport := cloudBootMetadataTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		response, _ := cloudBootMetadataTestResponse(http.StatusOK, http.Header{"Metadata-Flavor": {"Google"}}, cloudBootMetadataTestKey(byte(calls)))
		return response, nil
	})
	for _, fixture := range []byte{1, 2} {
		invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, nil, transport)
		if err != nil || invite == nil || invite.Bearer() != cloudBootMetadataTestKey(fixture) {
			t.Fatalf("the metadata reader did not return the current invite: %v", err)
		}
		invite.Erase()
	}
	if calls != 2 {
		t.Fatalf("expected fresh metadata on both calls, got %d reads", calls)
	}
}
