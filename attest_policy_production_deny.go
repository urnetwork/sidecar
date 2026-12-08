//go:build !ios_extension && !sidecar_http

// The production pipeline's refusal of staging-only identifiers (DESIGN-COMPUTE §5.4's codenames, D-TEEP-7): the
// operator's private registry, every JSON string of a production policy held against it, and the one-string check
// the release corpus scan (sidecarctl compute policy scan-corpus) runs over each release string. Text and entries
// are compared folded (computePolicyDenyFold), so a codename written in other case, with other separators or with
// an invisible character inside it is still found. A refusal names the registry line that matched and where, never
// the entry, the registry's path or the string, since the registry is the operator's private file.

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

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Refusal causes for the operator's list and the policy's text.
var (
	errComputePolicyProductionDenyConfig = errors.New("the production policy deny configuration is invalid")
	errComputePolicyProductionDenyText   = errors.New("the production policy contains staging-only text")
)

// The operator's staging-only identifiers, each folded, in the registry's order. Fixed once made, so safe for
// concurrent use.
type ComputePolicyProductionDenyList struct {
	// each entry as computePolicyDenyFold folds it
	identifiers []string
}

// identifiers as a deny list: at least one, each nonempty valid UTF-8 with no control character and no space at either
// end, holding a letter or a digit, and distinct from the others once folded. The list is copied. The error wraps
// ErrComputePolicyBuildRefused and errComputePolicyProductionDenyConfig and never repeats an entry.
func NewComputePolicyProductionDenyList(identifiers []string) (*ComputePolicyProductionDenyList, error) {
	refuse := func(format string, args ...any) error {
		return computePolicyBuildError(errComputePolicyProductionDenyConfig, format, args...)
	}
	if len(identifiers) == 0 {
		return nil, refuse("configure a nonempty list of distinct identifiers")
	}
	list := &ComputePolicyProductionDenyList{identifiers: make([]string, 0, len(identifiers))}
	for index, identifier := range identifiers {
		line := index + 1
		if identifier == "" || !utf8.ValidString(identifier) || strings.TrimSpace(identifier) != identifier ||
			strings.IndexFunc(identifier, unicode.IsControl) >= 0 {
			return nil, refuse("registry line %d is not one trimmed line of text", line)
		}
		folded := computePolicyDenyFold(identifier)
		if folded == "" {
			return nil, refuse("registry line %d holds no letter or digit", line)
		}
		if earlier := slices.Index(list.identifiers, folded); 0 <= earlier {
			return nil, refuse("registry line %d repeats line %d once folded", line, earlier+1)
		}
		list.identifiers = append(list.identifiers, folded)
	}
	return list, nil
}

// The registry line, from 1, of the first identifier text holds once both are folded; 0 where it holds none.
func (self *ComputePolicyProductionDenyList) Line(text string) int {
	folded := computePolicyDenyFold(text)
	for index, identifier := range self.identifiers {
		if strings.Contains(folded, identifier) {
			return index + 1
		}
	}
	return 0
}

// Checks one release string, as the release corpus scan reads it: nil where it holds no entry, else a refusal naming
// the registry line, never the string.
func (self *ComputePolicyProductionDenyList) CheckReleaseText(text string) error {
	if line := self.Line(text); line != 0 {
		return computePolicyBuildError(errComputePolicyProductionDenyText,
			"a release string holds the staging-only identifier on registry line %d", line)
	}
	return nil
}

// Whether err is a refusal for staging-only text, which the corpus scan's caller tells from every other failure.
func IsComputePolicyProductionDenyText(err error) bool {
	return errors.Is(err, errComputePolicyProductionDenyText)
}

// Whether err is a refusal of the operator's registry itself, which the corpus scan's caller tells from a match.
func IsComputePolicyProductionDenyConfig(err error) bool {
	return errors.Is(err, errComputePolicyProductionDenyConfig)
}

// text as the deny check compares it: NFKC, case folded, format characters (such as a zero-width space or a soft
// hyphen) dropped, and every run of what is not a letter, a digit or a mark read as one space, with none at either
// end. So "Example-Name", "EXAMPLE NAME", "example_name" and "example​-name" fold alike.
func computePolicyDenyFold(text string) string {
	folded := norm.NFKC.String(cases.Fold().String(norm.NFKC.String(text)))
	var builder strings.Builder
	builder.Grow(len(folded))
	separator := false
	for _, r := range folded {
		switch {
		case unicode.Is(unicode.Cf, r):
			// invisible: read as if it were not there
		case unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r):
			if separator && builder.Len() != 0 {
				builder.WriteByte(' ')
			}
			separator = false
			builder.WriteRune(r)
		default:
			separator = true
		}
	}
	return builder.String()
}

// Checks decoded JSON strings, member names and nested lines included, every occurrence of a duplicate among them,
// for a production builder given a release (ComputePolicyProductionRelease). The devices' parse still checks the typed
// document after it. Staging and builders without a release skip this check.
func (self *ComputePolicyBuilder) CheckProductionPolicyText(document []byte) error {
	if self.staging || self.production == nil {
		return nil
	}
	if self.production.denyErr != nil {
		return self.production.denyErr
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
		if line := self.production.deny.Line(value); line != 0 {
			return computePolicyBuildError(errComputePolicyProductionDenyText,
				"a production policy field ending at byte %d holds the staging-only identifier on registry line %d",
				decoder.InputOffset(), line)
		}
	}
}
