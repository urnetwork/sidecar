//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// "Sign in here" on AWS (DESIGN-COMPUTE.md §11.3's kept credential, D-ENC-21; QD-1670, QD-2042, QD-2045): a further
// device of the member signs in to a stack another device made, with a key of its own and no help from that device. The
// person approves a second, small stack in their own console, from a quick-create link over the release's device template
// (cloud_aws_device.json): one Roles Anywhere trust anchor for this device's CA certificate, tagged with the managed
// stack's id, and nothing else. The managed stack's role already trusts any certificate of the account whose issuer's OU
// names the stack, so it, its VM and the first device's anchor stay untouched, and no stack update can replace the VM.
//
//	name      ur-<stack id>-<the first 16 hex digits of the certificate's SHA-256>, one per device, as AddIdentity names
//	          an anchor
//	carries   the stack id, the CA certificate and the managed stack's profile ARN, all public, from the member's own
//	          stack record; no invite, key or credential
//	returns   the managed stack's Return to the app link with this device's anchor in it, which EndSignIn proves by this
//	          device's first session; its profile and role must be the record's
//
// A device whose certificate the record lists opens the outputs of the stack that made its anchor instead. Revoking a
// device deletes its anchor alone; the empty device stack left in the console costs nothing.

package sidecar

import (
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	_ "embed"
)

// The device template the release publishes, byte for byte: it names no image.
//
//go:embed cloud_aws_device.json
var cloudAwsDeviceTemplate []byte

// The device template's parameters, which its quick-create link sets as param_<name>, beside cloudAwsParameterDeviceCa.
const (
	cloudAwsParameterStack   = "Stack"
	cloudAwsParameterProfile = "Profile"
)

// How many hex digits of a CA certificate's SHA-256 name its device's stack and trust anchor.
const cloudAwsDeviceNameDigitCount = 16

var (
	// A Roles Anywhere profile's ARN, its region and account.
	cloudAwsProfileArnPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^arn:aws:rolesanywhere:([a-z0-9-]+):([0-9]{12}):profile/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	})
	// A device stack's name: the managed stack's, then its device's digits.
	cloudAwsDeviceStackNamePattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^ur-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9a-f]{16}$`)
	})
)

// A copy of the device template the release publishes: for the release's pipeline and sidecartest's AWS fake.
func CloudAwsDeviceTemplate() []byte {
	return slices.Clone(cloudAwsDeviceTemplate)
}

// The name of the stack that trusts the device whose CA certificate's SHA-256 is certificateSha256, in hex.
func cloudAwsDeviceStackName(stackId Id, certificateSha256 string) string {
	return cloudAwsStackName(stackId) + "-" + certificateSha256[:min(len(certificateSha256), cloudAwsDeviceNameDigitCount)]
}

// The sign-in of a device whose member's record has the stack: the device stack's quick-create link where the record
// lists no certificate of this device's, else the outputs of the stack that made its trust anchor.
func (self *cloudAwsAdapter) beginDeviceSignIn(record *CloudStackRecord) (*CloudSignInStart, error) {
	identity, err := self.args.Keyring.Identity(record.StackId, Id{}, true)
	if err != nil {
		return nil, err
	}
	resources := record.Resources
	deviceStackName := cloudAwsDeviceStackName(record.StackId, identity.CertificateSha256)
	// whichever stack's outputs come back, they name the profile and role the record holds
	state := &cloudAwsSignInState{
		stackId: record.StackId, stackName: cloudAwsStackName(record.StackId), region: record.Region,
		profileArn: resources.Names[cloudAwsNameProfile], roleArn: resources.Names[cloudAwsNameRole],
	}
	var link string
	switch {
	case resources.Names[cloudAwsNameTrustAnchor+"/"+identity.CertificateSha256] != "":
		link, err = cloudAwsOutputsLink(self.config, deviceStackName, record.Region)
	case slices.ContainsFunc(record.Devices, func(device CloudStackDevice) bool {
		return device.CertificateSha256 == identity.CertificateSha256
	}):
		link, err = cloudAwsOutputsLink(self.config, state.stackName, record.Region)
	default:
		link, err = cloudAwsDeviceLink(self.config, record, identity)
	}
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	start := &CloudSignInStart{Url: link}
	start.SetAdapterState(state)
	return start, nil
}

// The quick-create link of identity's device stack for the stack record names, refused unless the record's profile is of
// the record's own account and region and the certificate is a stack CA of this stack.
func cloudAwsDeviceLink(settings *cloudAwsConfig, record *CloudStackRecord, identity *CloudDeviceIdentity) (string, error) {
	consoleUrl, err := cloudAwsConsoleUrl(settings, settings.QuickCreateRoute)
	if err != nil {
		return "", err
	}
	templateUrl, err := url.Parse(settings.DeviceTemplateUrl)
	if err != nil || templateUrl.Scheme != "https" || templateUrl.Host == "" || templateUrl.Fragment != "" {
		return "", errCloudAwsSettings
	}
	resources := record.Resources
	profileArn := resources.Names[cloudAwsNameProfile]
	match := cloudAwsProfileArnPattern().FindStringSubmatch(profileArn)
	if match == nil || match[1] != record.Region || match[2] != resources.Account ||
		resources.Names[cloudAwsNameRole] != cloudAwsRoleArn(resources.Account, cloudAwsStackName(record.StackId)) {
		return "", ErrCloudStackUnreadable
	}
	certificate, err := x509.ParseCertificate(identity.CaCertificateDer)
	if err != nil {
		return "", err
	}
	if err := cloudAwsCheckDeviceCa(certificate, record.StackId); err != nil {
		return "", err
	}
	values := []struct {
		name  string
		value string
	}{
		{name: cloudAwsParameterDeviceCa, value: base64.StdEncoding.EncodeToString(certificate.Raw)},
		{name: cloudAwsParameterProfile, value: profileArn},
		{name: cloudAwsParameterStack, value: record.StackId.String()},
	}
	var fragment strings.Builder
	fragment.WriteString(settings.QuickCreateRoute)
	fragment.WriteString("?templateURL=" + url.QueryEscape(settings.DeviceTemplateUrl))
	fragment.WriteString("&stackName=" + cloudAwsDeviceStackName(record.StackId, identity.CertificateSha256))
	for _, parameter := range values {
		fragment.WriteString("&param_" + parameter.name + "=" + url.QueryEscape(parameter.value))
	}
	link := *consoleUrl
	link.RawQuery = "region=" + record.Region
	return link.String() + "#" + fragment.String(), nil
}

// The ARN of the role the stack named stackName makes for its devices in account.
func cloudAwsRoleArn(account string, stackName string) string {
	return "arn:aws:iam::" + account + ":role/" + stackName + "-devices"
}
