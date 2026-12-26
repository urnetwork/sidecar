//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The kept credential on AWS (D-ENC-21; DESIGN-COMPUTE.md §11.3): IAM Roles Anywhere's CreateSession, signed
// AWS4-X509-ECDSA-SHA256 with the device's own P-256 key and presenting its certificate, which the stack's trust
// anchor trusts by the device's CA, gives 15-minute credentials for the stack's role
// (https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html). The device asks
// for CloudSettings.TokenLifetime, 900 s, the least, which the template's profile allows; it holds the
// credentials in memory alone and asks again when they expire. A refusal, 401 or 403, means the anchor, the profile
// or the role is gone or disabled in the console, which the app reports as access removed there (§11.3). The first
// session after Return to the app is also how the device checks that link's values (§11.3, DESIGN-UI CL3).

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Asks Roles Anywhere for a session of the stack's role under the device's key, at the region of the stack's trust
// anchor, and returns its credentials. Refuses an answer that is not exactly one credential set for that role, or
// whose credentials have already expired.
func cloudAwsCreateSession(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	identities *cloudAwsReturn, signer crypto.Signer, certificate *x509.Certificate,
	now time.Time) (*cloudAwsCredentials, error) {
	if identities == nil || identities.trustAnchorArn == "" || identities.profileArn == "" ||
		identities.roleArn == "" || settings.sessionDuration <= 0 || settings.sessionDuration%time.Second != 0 {
		return nil, errCloudAwsSettings
	}
	endpoint, err := cloudAwsEndpoint(settings, cloudAwsServiceRolesAnywhere, identities.region)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(struct {
		DurationSeconds int64  `json:"durationSeconds"`
		ProfileArn      string `json:"profileArn"`
		RoleArn         string `json:"roleArn"`
		TrustAnchorArn  string `json:"trustAnchorArn"`
	}{
		DurationSeconds: int64(settings.sessionDuration / time.Second),
		ProfileArn:      identities.profileArn,
		RoleArn:         identities.roleArn,
		TrustAnchorArn:  identities.trustAnchorArn,
	})
	if err != nil {
		return nil, err
	}
	endpoint.Path = "/sessions"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if err := cloudAwsSignX509(request, payload, signer, certificate, identities.region, now); err != nil {
		return nil, err
	}
	body, err := cloudAwsSend(client, settings, request)
	if err != nil {
		return nil, err
	}

	answer := struct {
		CredentialSet []struct {
			RoleArn     string `json:"roleArn"`
			Credentials struct {
				AccessKeyId     string `json:"accessKeyId"`
				SecretAccessKey string `json:"secretAccessKey"`
				SessionToken    string `json:"sessionToken"`
				Expiration      string `json:"expiration"`
			} `json:"credentials"`
		} `json:"credentialSet"`
	}{}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.CredentialSet) != 1 {
		return nil, fmt.Errorf("%w: not one credential set", errCloudAwsResponse)
	}
	set := answer.CredentialSet[0]
	if set.RoleArn != "" && set.RoleArn != identities.roleArn {
		return nil, fmt.Errorf("%w: another role's session", errCloudAwsResponse)
	}
	expiration, err := time.Parse(time.RFC3339, set.Credentials.Expiration)
	if err != nil || set.Credentials.AccessKeyId == "" || set.Credentials.SecretAccessKey == "" ||
		set.Credentials.SessionToken == "" {
		return nil, fmt.Errorf("%w: incomplete credentials", errCloudAwsResponse)
	}
	if !now.Before(expiration) {
		return nil, fmt.Errorf("%w: the session has already expired", errCloudAwsResponse)
	}
	testHookSecret("cloud_aws_session_secret", []byte(set.Credentials.SecretAccessKey))
	testHookSecret("cloud_aws_session_token", []byte(set.Credentials.SessionToken))
	return &cloudAwsCredentials{
		accessKeyId:     set.Credentials.AccessKeyId,
		secretAccessKey: set.Credentials.SecretAccessKey,
		sessionToken:    set.Credentials.SessionToken,
		expiration:      expiration,
	}, nil
}
