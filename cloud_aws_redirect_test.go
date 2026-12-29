//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"net/http"
	"testing"
	"time"
)

// The AWS wizard sends a credential with the client that its host gives it, and follows no redirect either
// (TestCredentialedClientsFollowNoRedirect has the others).
func TestCloudAwsClientFollowsNoRedirect(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	aws, err := newCloudAwsTestAdapter(t, &now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if aws.client.CheckRedirect == nil || aws.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("the AWS wizard follows a redirect")
	}
}
