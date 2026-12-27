//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"strings"
)

// The signed endpoint and format declarations for remote TEE inference
// (§5.4, §6.6). Evidence and InstanceList use GET. Invoke uses POST.
// InvokeHeaders lists protocol field names.
type ComputePolicyTeeTransport struct {
	Evidence      ComputePolicyTeeEndpoint `json:"evidence"`
	InstanceList  ComputePolicyTeeEndpoint `json:"instance_list"`
	Invoke        ComputePolicyTeeEndpoint `json:"invoke"`
	BindingScheme string                   `json:"binding_scheme"`
	Envelope      string                   `json:"envelope"`
	InvokeHeaders []string                 `json:"invoke_headers"`
}

// An HTTPS authority on port 443 and an absolute path. A whole {model}
// segment stands for the signed provider model id.
type ComputePolicyTeeEndpoint struct {
	Host string `json:"host"`
	Path string `json:"path"`
}

var (
	computePolicyTeeEnvelopePattern = &lazyRegexp{expression: `^[a-z0-9]+(-[a-z0-9]+)*$`}
	computePolicyTeeModelIdPattern  = &lazyRegexp{expression: `^[A-Za-z0-9._~-]+$`}
)

// Holds the transport to the one remote binding this build reads, to the
// provider's own schemes, to path-safe provider model ids and to that
// binding's invoke header names; any other is a format refusal of the policy.
func (self *ComputePolicyTeeTransport) check(provider *ComputePolicyProvider, settings *AttestSettings) error {
	if self.BindingScheme != ComputePolicySchemeChutesE2e || !slices.Contains(provider.Schemes, self.BindingScheme) {
		return computePolicyFormatError("providers.transport.binding_scheme names no supported remote binding for the provider")
	}
	if len(self.Envelope) > settings.PolicyMaxIdByteCount || !computePolicyTeeEnvelopePattern.MatchString(self.Envelope) {
		return computePolicyFormatError("providers.transport.envelope is not a format id")
	}
	if err := self.Evidence.check("evidence", true, settings); err != nil {
		return err
	}
	if err := self.InstanceList.check("instance_list", true, settings); err != nil {
		return err
	}
	if err := self.Invoke.check("invoke", false, settings); err != nil {
		return err
	}
	for _, model := range provider.Models {
		id := model.ProviderModelId
		if id == "." || id == ".." || !computePolicyTeeModelIdPattern.MatchString(id) {
			return computePolicyFormatError("providers.transport needs provider model ids that fit one path segment")
		}
	}
	// The current remote binding's invoke takes these names (§6.6). The
	// stream header is used only by the streaming form.
	required := []string{"x-chute-id", "x-instance-id", "x-e2e-nonce"}
	for i, header := range self.InvokeHeaders {
		if header != "x-e2e-stream" && !slices.Contains(required, header) {
			return computePolicyFormatError("providers.transport.invoke_headers names an unsupported field")
		}
		if slices.Contains(self.InvokeHeaders[:i], header) {
			return computePolicyFormatError("providers.transport.invoke_headers names a field twice")
		}
	}
	for _, header := range required {
		if !slices.Contains(self.InvokeHeaders, header) {
			return computePolicyFormatError("providers.transport.invoke_headers is missing a required field")
		}
	}
	return nil
}

// Holds the endpoint to an HTTPS host name and an absolute route path whose
// one {model} segment, present exactly where withModel says, is the only
// substitution.
func (self ComputePolicyTeeEndpoint) check(field string, withModel bool, settings *AttestSettings) error {
	// DNS's name and label limits are settings whose defaults are DNS's own.
	if len(self.Host) > min(settings.PolicyMaxHostByteCount, settings.PolicyMaxIdByteCount) || !computePolicyHostPattern.MatchString(self.Host) {
		return computePolicyFormatError("providers.transport.%s.host is not an HTTPS host", field)
	}
	for _, label := range strings.Split(self.Host, ".") {
		if len(label) > settings.PolicyMaxHostLabelByteCount {
			return computePolicyFormatError("providers.transport.%s.host has a DNS label past %d bytes", field, settings.PolicyMaxHostLabelByteCount)
		}
	}
	if !computePolicyPathPattern.MatchString(self.Path) {
		return computePolicyFormatError("providers.transport.%s.path is not an absolute route path", field)
	}
	hasModel := false
	for _, segment := range strings.Split(self.Path[1:], "/") {
		switch segment {
		case "", ".", "..":
			return computePolicyFormatError("providers.transport.%s.path has an empty or dot segment", field)
		case "{model}":
			if hasModel {
				return computePolicyFormatError("providers.transport.%s.path has the model segment twice", field)
			}
			hasModel = true
		default:
			if strings.ContainsAny(segment, "{}") {
				return computePolicyFormatError("providers.transport.%s.path has an unknown substitution", field)
			}
		}
	}
	if withModel != hasModel {
		return computePolicyFormatError("providers.transport.%s.path has the wrong model substitution", field)
	}
	return nil
}
