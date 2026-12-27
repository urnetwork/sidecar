//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The two links of AWS's setup (DESIGN-COMPUTE.md §11.3's setup sign-in, §11.7's step 3; DESIGN-UI CL3).
//
// The quick-create link opens the person's own CloudFormation console in the system browser, where they sign in,
// never in the app, and approve the stack: the release's template, the stack's name ur-<stack id>, and the template's
// parameters as param_<name>. Everything after the console's page is the link's fragment, which a browser never sends
// to a server, so the invite reaches only the console's own script in the person's browser and the stack's VM. The
// link carries no credential, token or key of the person's cloud, and nothing secret of the device's: the device's CA
// certificate is public, B and the nonce bind nothing secret, and the invite is single-use and expires in minutes
// (§11.7's step 2).
//
// The Return to the app link is the stack's ReturnToApp output (ReturnToBrowser on ur.io), ur://cloud/aws#account=...&region=...&stack=...
// &anchor=...&profile=...&role=..., its values in the fragment alone, so an https rewrite of it would send none to a
// server either. The device takes it only whole: the stack its own, the ARNs all in that account and region, the
// trust anchor and profile Roles Anywhere's, and the role the stack's; it confirms them by its first CreateSession.
// The typed 12-digit account number, §11.3's other way back, waits on M8's check of alias ARNs for Roles Anywhere
// (vendor details), since a trust anchor's and a profile's ARNs carry ids the person cannot type.

package sidecar

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The fragment's keys in a Return to the app link, in the template's order.
const (
	cloudAwsReturnAccount = "account"
	cloudAwsReturnRegion  = "region"
	cloudAwsReturnStack   = "stack"
	cloudAwsReturnAnchor  = "anchor"
	cloudAwsReturnProfile = "profile"
	cloudAwsReturnRole    = "role"
)

// The length of the nonce B binds an enclave's evidence to (§11.7's step 5).
const cloudAwsNonceByteCount = 32

var (
	// An AWS commercial region's name: us-east-2, eu-west-1, ap-southeast-3.
	cloudAwsRegionPattern = &lazyRegexp{expression: `^[a-z]{2}(-[a-z]+)+-[0-9]$`}
	// A 12-digit account number.
	cloudAwsAccountPattern = &lazyRegexp{expression: `^[0-9]{12}$`}
	// A stack name the link gives: ur- and the stack id in Id's 8-4-4-4-12 form.
	cloudAwsStackNamePattern = &lazyRegexp{expression: `^ur-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`}
	// A Roles Anywhere resource id, a lowercase UUID.
	cloudAwsResourceIdPattern = &lazyRegexp{expression: `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`}
	// What an invite may hold: printable ASCII with no space, as the template's Invite allows; its length is the
	// template's to bound.
	cloudAwsInvitePattern = &lazyRegexp{expression: `^[!-~]+$`}
)

// What one quick-create link carries.
type cloudAwsLinkValues struct {
	// Names the stack ur-<id> and its tag.
	stackId Id
	// The region the stack is made in.
	region string
	// One of the three kinds.
	kind string
	// One of the settings' shapes.
	shape string
	// The data disk's size.
	dataDiskGiB int64
	// The enclave's bootstrap bundle B; empty for a cloud indexer.
	bootstrap []byte
	// The device's 32-byte nonce; empty for a cloud indexer.
	nonce []byte
	// The single-use invite the VM enrolls with.
	invite string
	// This device's own self-signed CA certificate for the stack, OU the stack id (question
	// storage-plan-cloud-kept-key), which the stack's trust anchor trusts. Public.
	deviceCa *x509.Certificate
}

// What a Return to the app link brought back.
type cloudAwsReturn struct {
	account        string
	region         string
	stackName      string
	trustAnchorArn string
	profileArn     string
	roleArn        string
}

// The stack's name for its id: ur- and the id in its 8-4-4-4-12 form.
func cloudAwsStackName(stackId Id) string {
	return cloudAwsStackNamePrefix + stackId.String()
}

// Whether the settings name the release's template, by an https url with no fragment.
func cloudAwsNamesTemplate(settings *cloudAwsConfig) bool {
	templateUrl, err := url.Parse(settings.TemplateUrl)
	return err == nil && templateUrl.Scheme == "https" && templateUrl.Host != "" && templateUrl.Fragment == ""
}

// The quick-create link for values, refused unless every value has the template's form and the settings offer it, so
// a link for something AWS does not offer is never opened.
func cloudAwsQuickCreateLink(settings *cloudAwsConfig, values *cloudAwsLinkValues) (string, error) {
	consoleUrl, err := cloudAwsConsoleUrl(settings, settings.QuickCreateRoute)
	if err != nil || settings.offer == nil {
		return "", errCloudAwsSettings
	}
	if !cloudAwsNamesTemplate(settings) {
		return "", errCloudAwsSettings
	}
	if values.stackId == (Id{}) || !cloudAwsRegionPattern.MatchString(values.region) ||
		!cloudAwsKindIsKnown(values.kind) {
		return "", errCloudAwsNotOffered
	}
	instanceType := settings.offer.ShapeMachineTypes[values.shape]
	if instanceType == "" || values.dataDiskGiB < 1 || settings.offer.DataDiskMaxGiB < values.dataDiskGiB {
		return "", errCloudAwsNotOffered
	}
	enclave := cloudAwsKindIsEnclave(values.kind)
	if enclave {
		if !slices.Contains(settings.offer.KindRegions[values.kind], values.region) {
			return "", errCloudAwsNotOffered
		}
		if len(values.bootstrap) == 0 || len(values.nonce) != cloudAwsNonceByteCount {
			return "", fmt.Errorf("%w: an enclave needs its bootstrap bundle and nonce", errCloudAwsSettings)
		}
	} else if len(values.bootstrap) != 0 || len(values.nonce) != 0 {
		return "", fmt.Errorf("%w: a cloud indexer takes no bootstrap bundle or nonce", errCloudAwsSettings)
	}
	if !cloudAwsInvitePattern.MatchString(values.invite) {
		return "", fmt.Errorf("%w: the invite", errCloudAwsSettings)
	}
	if err := cloudAwsCheckDeviceCa(values.deviceCa, values.stackId); err != nil {
		return "", err
	}

	parameterValues := map[string]string{
		cloudAwsParameterBootstrap:            base64.RawURLEncoding.EncodeToString(values.bootstrap),
		cloudAwsParameterNonce:                base64.RawURLEncoding.EncodeToString(values.nonce),
		cloudAwsParameterInvite:               values.invite,
		cloudAwsParameterDeviceCa:             base64.StdEncoding.EncodeToString(values.deviceCa.Raw),
		cloudAwsParameterInstanceType:         instanceType,
		cloudAwsParameterDataDiskGiB:          strconv.FormatInt(values.dataDiskGiB, 10),
		cloudAwsParameterKind:                 values.kind,
		cloudAwsParameterAttributeConditioned: strconv.FormatBool(settings.AttributeConditioned),
		cloudAwsParameterAnchorTagConditioned: strconv.FormatBool(settings.AnchorTagConditioned),
	}
	// the link sets exactly the embedded template's parameters, so a template and a build that drift apart refuse
	templateNames, err := cloudAwsTemplateParameterNames()
	if err != nil {
		return "", err
	}
	linkNames := make([]string, 0, len(parameterValues))
	for name := range parameterValues {
		linkNames = append(linkNames, name)
	}
	slices.Sort(linkNames)
	if !slices.Equal(linkNames, templateNames) {
		return "", fmt.Errorf("%w: the link's parameters are not the template's", errCloudAwsSettings)
	}

	var fragment strings.Builder
	fragment.WriteString(settings.QuickCreateRoute)
	fragment.WriteString("?templateURL=" + url.QueryEscape(cloudAwsTemplateOf(settings.TemplateUrl, values.bootstrap)))
	fragment.WriteString("&stackName=" + cloudAwsStackName(values.stackId))
	for _, name := range linkNames {
		fragment.WriteString("&param_" + name + "=" + url.QueryEscape(parameterValues[name]))
	}
	link := *consoleUrl
	link.RawQuery = "region=" + values.region
	return link.String() + "#" + fragment.String(), nil
}

// The console's page, refused unless it is https with no query or fragment and route is a fragment path.
func cloudAwsConsoleUrl(settings *cloudAwsConfig, route string) (*url.URL, error) {
	consoleUrl, err := url.Parse(settings.ConsoleUrl)
	if err != nil || consoleUrl.Scheme != "https" || consoleUrl.Host == "" || consoleUrl.RawQuery != "" ||
		consoleUrl.Fragment != "" || !strings.HasPrefix(route, "/") {
		return nil, errCloudAwsSettings
	}
	return consoleUrl, nil
}

// The console's page of the stack's outputs in region, where the person takes Return to the app again: a sign-in for
// a stack that exists. It carries nothing but the stack's name and region.
func cloudAwsOutputsLink(settings *cloudAwsConfig, stackName string, region string) (string, error) {
	consoleUrl, err := cloudAwsConsoleUrl(settings, settings.OutputsRoute)
	if err != nil {
		return "", err
	}
	if !cloudAwsStackNamePattern.MatchString(stackName) && !cloudAwsDeviceStackNamePattern().MatchString(stackName) ||
		!cloudAwsRegionPattern.MatchString(region) {
		return "", errCloudAwsNotOffered
	}
	link := *consoleUrl
	link.RawQuery = "region=" + region
	return link.String() + "#" + settings.OutputsRoute + "?stackId=" + stackName, nil
}

// Refuses a device CA the stack's trust anchor should not trust: not a CA, not self-signed, not this stack's by its
// OU, or not a P-256 key, the device key's curve (question storage-plan-cloud-kept-key).
func cloudAwsCheckDeviceCa(certificate *x509.Certificate, stackId Id) error {
	if certificate == nil || !certificate.IsCA || !certificate.BasicConstraintsValid ||
		certificate.CheckSignatureFrom(certificate) != nil {
		return fmt.Errorf("%w: the device CA is not a self-signed CA", errCloudAwsSettings)
	}
	if !slices.Equal(certificate.Subject.OrganizationalUnit, []string{stackId.String()}) {
		return fmt.Errorf("%w: the device CA's OU is not the stack's", errCloudAwsSettings)
	}
	if publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey); !ok || publicKey.Curve != elliptic.P256() {
		return fmt.Errorf("%w: the device CA's key is not P-256", errCloudAwsSettings)
	}
	return nil
}

// Takes a Return to the app link for the stack named stackName, refusing it whole unless it is the settings' return
// url followed by a fragment holding each of the six values once and nothing else, the ARNs all in the account and
// region it names.
func cloudAwsParseReturnLink(settings *cloudAwsConfig, link string, stackName string) (*cloudAwsReturn, error) {
	if settings.ReturnUrl == "" || strings.ContainsAny(settings.ReturnUrl, "?#") {
		return nil, errCloudAwsSettings
	}
	fragment, found := strings.CutPrefix(link, settings.ReturnUrl+"#")
	if !found {
		return nil, fmt.Errorf("%w: not a return link, or its values are outside its fragment", errCloudAwsReturnLink)
	}
	values := map[string]string{}
	for _, pair := range strings.Split(fragment, "&") {
		name, value, found := strings.Cut(pair, "=")
		// no escaping: every value is a name or an ARN, which needs none
		if !found || value == "" || strings.ContainsAny(value, "%+ #?=&") {
			return nil, fmt.Errorf("%w: a malformed value", errCloudAwsReturnLink)
		}
		if _, repeated := values[name]; repeated {
			return nil, fmt.Errorf("%w: %s repeated", errCloudAwsReturnLink, name)
		}
		values[name] = value
	}
	names := []string{cloudAwsReturnAccount, cloudAwsReturnRegion, cloudAwsReturnStack, cloudAwsReturnAnchor,
		cloudAwsReturnProfile, cloudAwsReturnRole}
	if len(values) != len(names) {
		return nil, fmt.Errorf("%w: not the six values", errCloudAwsReturnLink)
	}
	for _, name := range names {
		if values[name] == "" {
			return nil, fmt.Errorf("%w: %s missing", errCloudAwsReturnLink, name)
		}
	}
	account, region := values[cloudAwsReturnAccount], values[cloudAwsReturnRegion]
	if !cloudAwsAccountPattern.MatchString(account) || !cloudAwsRegionPattern.MatchString(region) {
		return nil, fmt.Errorf("%w: the account or region", errCloudAwsReturnLink)
	}
	if !cloudAwsStackNamePattern.MatchString(stackName) || values[cloudAwsReturnStack] != stackName {
		return nil, fmt.Errorf("%w: another stack's", errCloudAwsReturnLink)
	}
	rolesAnywherePrefix := "arn:aws:rolesanywhere:" + region + ":" + account + ":"
	for name, resource := range map[string]string{cloudAwsReturnAnchor: "trust-anchor/", cloudAwsReturnProfile: "profile/"} {
		id, found := strings.CutPrefix(values[name], rolesAnywherePrefix+resource)
		if !found || !cloudAwsResourceIdPattern.MatchString(id) {
			return nil, fmt.Errorf("%w: the %s is not in this account and region", errCloudAwsReturnLink, name)
		}
	}
	if values[cloudAwsReturnRole] != cloudAwsRoleArn(account, stackName) {
		return nil, fmt.Errorf("%w: the role is not the stack's", errCloudAwsReturnLink)
	}
	return &cloudAwsReturn{
		account:        account,
		region:         region,
		stackName:      stackName,
		trustAnchorArn: values[cloudAwsReturnAnchor],
		profileArn:     values[cloudAwsReturnProfile],
		roleArn:        values[cloudAwsReturnRole],
	}, nil
}
