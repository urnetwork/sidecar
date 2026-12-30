//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The AWS fake's IAM (§22.4, FS-144; STORAGE-814 T67): every signature checked by the fake's own Signature Version 4,
// written apart from the adapter's, and every act granted as the template's role grants it.
//
//   - CreateSession (AWS4-X509-ECDSA-SHA256): the certificate in X-Amz-X509 must chain to an enabled trust anchor of
//     the region named in the body, be valid now, carry the serial its Credential names and have signed the request
//     with its key; the profile must be enabled and name the role, the duration at most the profile's 900 s, and the
//     role must trust the certificate's issuer OU, which names the role's stack. A session is 15-minute credentials.
//   - Every other call (AWS4-HMAC-SHA256): a live session's access key, its token in X-Amz-Security-Token, a scope of
//     the endpoint's region and service, and a signature over host, X-Amz-Date and the token. A deleted role refuses
//     its sessions from then on; a deleted trust anchor refuses only new sessions, as AWS's do.
//   - The role's scope: EC2's Describe calls anywhere; StartInstances, StopInstances, TerminateInstances and
//     GetConsoleOutput on instances tagged ur:stack=<its stack>; ModifyInstanceAttribute there only under the
//     template's AttributeConditioned, for the template's instance types or user data; ModifyVolume and DeleteVolume on
//     its tagged volumes; DescribeStacks on its stack; CreateTrustAnchor with its tag alone, and Get and Delete on
//     anchors with its tag, where AnchorTagConditioned holds. Everything else is refused.

package sidecartest

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Signature Version 4's fixed names.
const (
	fakeAwsAlgorithmHmac = "AWS4-HMAC-SHA256"
	fakeAwsAlgorithmX509 = "AWS4-X509-ECDSA-SHA256"
	fakeAwsStampLayout   = "20060102T150405Z"
	fakeAwsDayLayout     = "20060102"
	// How far a request's X-Amz-Date may stand from the fake's clock.
	fakeAwsSkew = 5 * time.Minute
)

// The instance types the template's role lets ModifyInstanceAttribute set.
var fakeAwsResizeTypes = []string{"m6a.large", "m6a.xlarge", "m6a.2xlarge"}

// An Authorization header's parts.
type fakeAwsAuthorization struct {
	algorithm     string
	credential    string
	day           string
	region        string
	service       string
	signedHeaders []string
	signature     []byte
}

// The Authorization header's parts, nil where it is not of Signature Version 4's form.
func fakeAwsParseAuthorization(header string) *fakeAwsAuthorization {
	algorithm, rest, found := strings.Cut(header, " ")
	if !found {
		return nil
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ", ") {
		name, value, found := strings.Cut(part, "=")
		if !found {
			return nil
		}
		fields[name] = value
	}
	scope := strings.Split(fields["Credential"], "/")
	signature, err := hex.DecodeString(fields["Signature"])
	if len(fields) != 3 || len(scope) != 5 || scope[4] != "aws4_request" || err != nil || fields["SignedHeaders"] == "" {
		return nil
	}
	return &fakeAwsAuthorization{
		algorithm: algorithm, credential: scope[0], day: scope[1], region: scope[2], service: scope[3],
		signedHeaders: strings.Split(fields["SignedHeaders"], ";"), signature: signature,
	}
}

// RFC 3986's escaping, as Signature Version 4 asks.
func fakeAwsEscape(text string) string {
	return strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
}

// The string a request's signature signs, by the fake's own reading of Signature Version 4: "" where a signed header
// is missing or host and X-Amz-Date are not among them.
func fakeAwsStringToSign(request *http.Request, body []byte, authorization *fakeAwsAuthorization) string {
	if !slices.Contains(authorization.signedHeaders, "host") || !slices.Contains(authorization.signedHeaders, "x-amz-date") ||
		!slices.IsSorted(authorization.signedHeaders) {
		return ""
	}
	path := request.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	pairs := []string{}
	for name, values := range request.URL.Query() {
		for _, value := range values {
			pairs = append(pairs, fakeAwsEscape(name)+"="+fakeAwsEscape(value))
		}
	}
	slices.Sort(pairs)
	headers := ""
	for _, name := range authorization.signedHeaders {
		value := request.Header.Get(name)
		if name == "host" {
			value = request.URL.Host
		}
		if value == "" {
			return ""
		}
		headers += name + ":" + strings.Join(strings.Fields(value), " ") + "\n"
	}
	bodySum := sha256.Sum256(body)
	canonical := strings.Join([]string{request.Method, path, strings.Join(pairs, "&"), headers,
		strings.Join(authorization.signedHeaders, ";"), hex.EncodeToString(bodySum[:])}, "\n")
	canonicalSum := sha256.Sum256([]byte(canonical))
	scope := strings.Join([]string{authorization.day, authorization.region, authorization.service, "aws4_request"}, "/")
	return strings.Join([]string{authorization.algorithm, request.Header.Get("X-Amz-Date"), scope, hex.EncodeToString(canonicalSum[:])}, "\n")
}

// Whether the request's X-Amz-Date is within the skew of now and names the scope's day.
func (self *FakeAws) dateCurrent(request *http.Request, authorization *fakeAwsAuthorization) bool {
	signedAt, err := time.Parse(fakeAwsStampLayout, request.Header.Get("X-Amz-Date"))
	if err != nil || signedAt.Format(fakeAwsDayLayout) != authorization.day {
		return false
	}
	now := self.now()
	return !signedAt.Before(now.Add(-fakeAwsSkew)) && !now.Add(fakeAwsSkew).Before(signedAt)
}

// HMAC-SHA256 of text under key.
func fakeAwsHmac(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}

// The session's role for a request signed AWS4-HMAC-SHA256 for service in region, or the status and AWS's code that
// refuse it. The caller holds stateLock.
func (self *FakeAws) verifyHmacWithLock(request *http.Request, body []byte, service string, region string) (*fakeAwsRole, int, string) {
	authorization := fakeAwsParseAuthorization(request.Header.Get("Authorization"))
	if authorization == nil || authorization.algorithm != fakeAwsAlgorithmHmac {
		return nil, http.StatusForbidden, "IncompleteSignature"
	}
	session := self.sessions[authorization.credential]
	if session == nil {
		return nil, http.StatusUnauthorized, "AuthFailure"
	}
	role := self.roles[session.roleArn]
	if !self.now().Before(session.expiration) {
		return role, http.StatusForbidden, "ExpiredToken"
	}
	if authorization.region != region || authorization.service != service || !self.dateCurrent(request, authorization) ||
		!slices.Contains(authorization.signedHeaders, "x-amz-security-token") ||
		request.Header.Get("X-Amz-Security-Token") != session.sessionToken {
		return role, http.StatusForbidden, "SignatureDoesNotMatch"
	}
	stringToSign := fakeAwsStringToSign(request, body, authorization)
	key := fakeAwsHmac([]byte("AWS4"+session.secretAccessKey), authorization.day)
	key = fakeAwsHmac(key, region)
	key = fakeAwsHmac(key, service)
	key = fakeAwsHmac(key, "aws4_request")
	if stringToSign == "" || !hmac.Equal(fakeAwsHmac(key, stringToSign), authorization.signature) {
		return role, http.StatusForbidden, "SignatureDoesNotMatch"
	}
	if role == nil {
		// the role was deleted in the console
		return nil, http.StatusForbidden, "AccessDenied"
	}
	return role, 0, ""
}

// AWS's code refusing role's act on instance, "" where the template's policy grants it.
func (self *FakeAws) authorizeInstanceWithLock(role *fakeAwsRole, instance *fakeAwsInstance, form url.Values) string {
	if instance.stackTag != role.stackId.String() {
		return "UnauthorizedOperation"
	}
	if form.Get("Action") != "ModifyInstanceAttribute" {
		return ""
	}
	instanceType, userData := form.Get("InstanceType.Value"), form.Get("UserData.Value")
	if !role.attributeConditioned || (instanceType == "") == (userData == "") ||
		(instanceType != "" && !slices.Contains(fakeAwsResizeTypes, instanceType)) {
		return "UnauthorizedOperation"
	}
	return ""
}

// Roles Anywhere's CreateSession: the certificate's signature, its anchor, the profile and the role's trust, then 15
// minutes of credentials. The caller holds stateLock.
func (self *FakeAws) createSessionWithLock(request *http.Request, body []byte, region string) *http.Response {
	call := &FakeAwsCall{Service: "rolesanywhere", Action: "CreateSession", Region: region}
	defer self.keepWithLock(call)
	refuse := func(status int, code string) *http.Response {
		call.Refused = code
		return fakeAwsJsonError(request, status, code)
	}
	authorization := fakeAwsParseAuthorization(request.Header.Get("Authorization"))
	if authorization == nil || authorization.algorithm != fakeAwsAlgorithmX509 || authorization.region != region ||
		authorization.service != "rolesanywhere" || !self.dateCurrent(request, authorization) ||
		!slices.Contains(authorization.signedHeaders, "x-amz-x509") {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	leafDer, err := base64.StdEncoding.DecodeString(request.Header.Get("X-Amz-X509"))
	if err != nil {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	leaf, err := x509.ParseCertificate(leafDer)
	if err != nil || leaf.SerialNumber.String() != authorization.credential || leaf.IsCA {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	stringToSign := fakeAwsStringToSign(request, body, authorization)
	digest := sha256.Sum256([]byte(stringToSign))
	if !ok || stringToSign == "" || !ecdsa.VerifyASN1(key, digest[:], authorization.signature) {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	asked := struct {
		DurationSeconds int64  `json:"durationSeconds"`
		ProfileArn      string `json:"profileArn"`
		RoleArn         string `json:"roleArn"`
		TrustAnchorArn  string `json:"trustAnchorArn"`
	}{}
	if err := json.Unmarshal(body, &asked); err != nil {
		return refuse(http.StatusBadRequest, "ValidationException")
	}
	call.Resource = asked.TrustAnchorArn
	now := self.now()
	anchor := self.anchors[asked.TrustAnchorArn]
	if anchor == nil || !anchor.enabled || anchor.region != region {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	ca, err := x509.ParseCertificate(anchor.certificateDer)
	if err != nil || leaf.CheckSignatureFrom(ca) != nil || now.Before(leaf.NotBefore) || leaf.NotAfter.Before(now) ||
		now.Before(ca.NotBefore) || ca.NotAfter.Before(now) {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	profile := self.profiles[asked.ProfileArn]
	role := self.roles[asked.RoleArn]
	if profile == nil || !profile.enabled || !slices.Contains(profile.roleArns, asked.RoleArn) || role == nil ||
		asked.DurationSeconds < 1 || fakeAwsProfileDurationSeconds < asked.DurationSeconds {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	// the role's trust: aws:PrincipalTag/x509Issuer/OU is the stack's id
	call.StackId = role.stackId
	if !slices.Equal(leaf.Issuer.OrganizationalUnit, []string{role.stackId.String()}) {
		return refuse(http.StatusForbidden, "AccessDeniedException")
	}
	session := &fakeAwsSession{
		accessKeyId: "ASIA" + strings.ToUpper(fakeAwsHex(8)), secretAccessKey: base64.RawStdEncoding.EncodeToString([]byte(fakeAwsHex(15))),
		sessionToken: base64.StdEncoding.EncodeToString([]byte(fakeAwsHex(48))), expiration: now.Add(time.Duration(asked.DurationSeconds) * time.Second),
		roleArn: role.arn,
	}
	self.sessions[session.accessKeyId] = session
	encoded, err := json.Marshal(map[string]any{
		"credentialSet": []map[string]any{{
			"roleArn": role.arn,
			"credentials": map[string]string{
				"accessKeyId": session.accessKeyId, "secretAccessKey": session.secretAccessKey,
				"sessionToken": session.sessionToken, "expiration": session.expiration.UTC().Format(time.RFC3339),
			},
		}},
		"subjectArn": "arn:aws:rolesanywhere:" + region + ":" + fakeAwsAccount + ":subject/" + fakeAwsUuid(),
	})
	if err != nil {
		panic(err)
	}
	return fakeAwsResponse(request, http.StatusCreated, "application/json", string(encoded))
}
