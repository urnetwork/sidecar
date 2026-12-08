//go:build !ios_extension && !sidecar_http

// Checks the production policy's text against the operator's staging-only identifiers (DESIGN-COMPUTE §5.4).
// The list stays with the builder. No entry or input string is included in a refusal.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Refusal causes for the operator's list and the policy's text.
var (
	errComputePolicyProductionDenyConfig = errors.New("the production policy deny configuration is invalid")
	errComputePolicyProductionDenyText   = errors.New("the production policy contains staging-only text")
)

// An immutable copy of the operator's list, normalized when the builder is constructed.
type computePolicyProductionDeny struct {
	identifiers []string
	invalid     bool
}

// Copies a supplied list. The zero value leaves existing builders without a configured list.
func newComputePolicyProductionDeny(identifiers []string) computePolicyProductionDeny {
	if identifiers == nil {
		return computePolicyProductionDeny{}
	}
	if len(identifiers) == 0 {
		return computePolicyProductionDeny{invalid: true}
	}
	deny := computePolicyProductionDeny{identifiers: make([]string, 0, len(identifiers))}
	for _, identifier := range identifiers {
		if identifier == "" || !utf8.ValidString(identifier) || strings.TrimSpace(identifier) != identifier ||
			strings.IndexFunc(identifier, unicode.IsControl) >= 0 {
			return computePolicyProductionDeny{invalid: true}
		}
		folded := strings.ToLower(identifier)
		if slices.Contains(deny.identifiers, folded) {
			return computePolicyProductionDeny{invalid: true}
		}
		deny.identifiers = append(deny.identifiers, folded)
	}
	return deny
}

// Checks decoded JSON strings, including member names and any nested policy lines, for the production pipeline.
// The normal policy parser still checks the typed document. Staging and builders without a list skip this check.
func (self *ComputePolicyBuilder) CheckProductionPolicyText(document []byte) error {
	if self.staging {
		return nil
	}
	if self.productionDeny.invalid {
		return computePolicyBuildError(errComputePolicyProductionDenyConfig, "configure a nonempty list of distinct identifiers")
	}
	if len(self.productionDeny.identifiers) == 0 {
		return nil
	}
	if self.settings.Attest.PolicyMaxByteCount < len(document) {
		return computePolicyBuildError(errComputePolicyBuildFormat, "the production policy is past the document size limit")
	}
	if !utf8.Valid(document) || !json.Valid(document) {
		return computePolicyBuildError(errComputePolicyBuildFormat, "the production policy is not one JSON document")
	}

	// Read tokens in order, including every occurrence of a duplicate key or value.
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return computePolicyBuildError(errComputePolicyBuildFormat, "the production policy's JSON does not read")
		}
		value, ok := token.(string)
		if !ok {
			continue
		}
		folded := strings.ToLower(value)
		for _, identifier := range self.productionDeny.identifiers {
			if strings.Contains(folded, identifier) {
				return computePolicyBuildError(errComputePolicyProductionDenyText,
					"a production policy field ending at byte %d contains a staging-only identifier", decoder.InputOffset())
			}
		}
	}
}
