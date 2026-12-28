//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Settings whose every endpoint is server.
func cloudAwsTestServerSettings(server *httptest.Server) *cloudAwsConfig {
	settings := cloudAwsTestSettings()
	for _, service := range []string{cloudAwsServiceEc2, cloudAwsServiceCloudFormation, cloudAwsServiceRolesAnywhere, cloudAwsServiceIam} {
		settings.offer.EndpointUrls[service] = server.URL
	}
	return settings
}

// The identities a stack's Return to the app link names, for a synthetic stack in us-east-2.
func cloudAwsTestIdentities(stackName string) *cloudAwsReturn {
	return &cloudAwsReturn{
		account:        "123456789012",
		region:         "us-east-2",
		stackName:      stackName,
		trustAnchorArn: "arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/0f0e0d0c-0b0a-4909-8807-060504030201",
		profileArn:     "arn:aws:rolesanywhere:us-east-2:123456789012:profile/01020304-0506-4708-8900-0a0b0c0d0e0f",
		roleArn:        "arn:aws:iam::123456789012:role/" + stackName + "-devices",
	}
}

// A CreateSession answer with one credential set for roleArn, expiring at expiration.
func cloudAwsTestSessionAnswer(roleArn string, expiration time.Time) map[string]any {
	return map[string]any{
		"credentialSet": []any{map[string]any{
			"roleArn": roleArn,
			"credentials": map[string]any{
				"accessKeyId":     "ASIASYNTHETIC0001",
				"secretAccessKey": "synthetic-secret-access-key",
				"sessionToken":    "synthetic-session-token",
				"expiration":      expiration.UTC().Format(time.RFC3339),
			},
		}},
		"subjectArn": "arn:aws:rolesanywhere:us-east-2:123456789012:subject/synthetic",
	}
}

func TestCloudAwsCreateSessionSignedByTheDevice(t *testing.T) {
	stackId := NewId()
	key, certificate := cloudAwsTestDeviceCertificate(t, stackId)
	identities := cloudAwsTestIdentities(cloudAwsStackName(stackId))
	requestCount := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestCount += 1
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if request.Method != http.MethodPost || request.URL.Path != "/sessions" {
			t.Errorf("%s %s", request.Method, request.URL.Path)
		}
		verified, err := cloudAwsTestVerifyX509(request, body, "us-east-2", cloudAwsTestSuiteTime)
		if err != nil || !verified.Equal(certificate) {
			t.Errorf("Roles Anywhere would refuse the signature: %v", err)
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		asked := map[string]any{}
		if err := json.Unmarshal(body, &asked); err != nil {
			t.Error(err)
		}
		want := map[string]any{"durationSeconds": float64(900), "profileArn": identities.profileArn,
			"roleArn": identities.roleArn, "trustAnchorArn": identities.trustAnchorArn}
		if len(asked) != len(want) {
			t.Errorf("asked %v", asked)
		}
		for name, value := range want {
			if asked[name] != value {
				t.Errorf("asked %s %v, want %v", name, asked[name], value)
			}
		}
		json.NewEncoder(writer).Encode(cloudAwsTestSessionAnswer(identities.roleArn, cloudAwsTestSuiteTime.Add(15*time.Minute)))
	}))
	defer server.Close()

	credentials, err := cloudAwsCreateSession(context.Background(), server.Client(), cloudAwsTestServerSettings(server),
		identities, key, certificate, cloudAwsTestSuiteTime)
	if err != nil {
		t.Fatal(err)
	}
	if requestCount != 1 || credentials.accessKeyId != "ASIASYNTHETIC0001" ||
		credentials.secretAccessKey != "synthetic-secret-access-key" ||
		credentials.sessionToken != "synthetic-session-token" ||
		!credentials.expiration.Equal(cloudAwsTestSuiteTime.Add(15*time.Minute)) {
		t.Errorf("credentials %+v after %d requests", credentials, requestCount)
	}
}

func TestCloudAwsCreateSessionRefusals(t *testing.T) {
	stackId := NewId()
	key, certificate := cloudAwsTestDeviceCertificate(t, stackId)
	identities := cloudAwsTestIdentities(cloudAwsStackName(stackId))
	for _, answer := range []struct {
		name    string
		want    error
		respond func(writer http.ResponseWriter)
	}{
		{name: "the anchor deleted in the console", want: errCloudAwsAccessRemoved, respond: func(writer http.ResponseWriter) {
			writer.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
			writer.WriteHeader(http.StatusForbidden)
			io.WriteString(writer, `{"message":"Untrusted signing certificate."}`)
		}},
		{name: "a server error", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			writer.WriteHeader(http.StatusInternalServerError)
		}},
		{name: "two credential sets", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			answer := cloudAwsTestSessionAnswer(identities.roleArn, cloudAwsTestSuiteTime.Add(15*time.Minute))
			sets := answer["credentialSet"].([]any)
			answer["credentialSet"] = append(sets, sets[0])
			json.NewEncoder(writer).Encode(answer)
		}},
		{name: "another role", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			json.NewEncoder(writer).Encode(cloudAwsTestSessionAnswer("arn:aws:iam::123456789012:role/Admin",
				cloudAwsTestSuiteTime.Add(15*time.Minute)))
		}},
		{name: "already expired", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			json.NewEncoder(writer).Encode(cloudAwsTestSessionAnswer(identities.roleArn, cloudAwsTestSuiteTime))
		}},
		{name: "no session token", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			answer := cloudAwsTestSessionAnswer(identities.roleArn, cloudAwsTestSuiteTime.Add(15*time.Minute))
			delete(answer["credentialSet"].([]any)[0].(map[string]any)["credentials"].(map[string]any), "sessionToken")
			json.NewEncoder(writer).Encode(answer)
		}},
		{name: "an answer past the bound", want: errCloudAwsResponse, respond: func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"credentialSet":[],"padding":"`+strings.Repeat("x", 1024*1024)+`"}`)
		}},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			answer.respond(writer)
		}))
		credentials, err := cloudAwsCreateSession(context.Background(), server.Client(), cloudAwsTestServerSettings(server),
			identities, key, certificate, cloudAwsTestSuiteTime)
		server.Close()
		if !errors.Is(err, answer.want) || credentials != nil {
			t.Errorf("%s: %v", answer.name, err)
		}
	}

	// nothing is sent to an endpoint that is not https, or for a region that is not a region's name
	settings := cloudAwsTestSettings()
	settings.offer.EndpointUrls[cloudAwsServiceRolesAnywhere] = "http://rolesanywhere.{region}.example"
	if _, err := cloudAwsCreateSession(context.Background(), &http.Client{}, settings, identities, key, certificate,
		cloudAwsTestSuiteTime); !errors.Is(err, errCloudAwsSettings) {
		t.Errorf("plain http: %v", err)
	}
	elsewhere := *identities
	elsewhere.region = "us-east-2.attacker.example/"
	if _, err := cloudAwsCreateSession(context.Background(), &http.Client{}, cloudAwsTestSettings(), &elsewhere, key,
		certificate, cloudAwsTestSuiteTime); !errors.Is(err, errCloudAwsNotOffered) {
		t.Errorf("a host in the region: %v", err)
	}
}
