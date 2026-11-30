//go:build !ios_extension && !sidecar_http

// service_call's rules (DESIGN-COMPUTE §25.4, §25.10; R-CONN-1, D-CONN-6; CONN-M13-03): what a definition says each
// call is, by its method and its canonical path (oauth_path.go).
//
//	classes     read; write, which changes only the person's own data; send, which reaches other people; typed,
//	            whose paths a typed tool owns for every method, reads included, so service_call refuses them naming
//	            the tool; refused (watch, subscriptions, sharing, batch endpoints)
//	patterns    a path of segments: a literal, written canonical; * or {name}, one segment; **, any number of
//	            segments, none among them; matched against the canonical path's segments, both case-folded where the
//	            API's paths are case-insensitive (Graph's)
//	precedence  of the rules that match, the strictest class wins: refused, then typed, then send, write and read,
//	            so a refused rule wins over every other (§25.4) and no broader rule can make a send a write; among
//	            rules of one class, the first written. A rule names its methods, or none for every method; a typed
//	            rule names none, since it owns every method on its paths
//	defaults    a GET or HEAD no rule names is read, and any other method no rule names is send (§25.4), which in a
//	            tainted run always goes to the person (§25.10)
//
// Rules are parsed with their definition (oauth_definition.go) and immutable after: safe for concurrent use.

package sidecar

import (
	"regexp"
	"slices"
	"strings"
)

// service_call's classes (§25.4, §25.10): identifiers.
type ServiceRuleClass string

const (
	ServiceRuleRead    ServiceRuleClass = "read"
	ServiceRuleWrite   ServiceRuleClass = "write"
	ServiceRuleSend    ServiceRuleClass = "send"
	ServiceRuleTyped   ServiceRuleClass = "typed"
	ServiceRuleRefused ServiceRuleClass = "refused"
)

// The classes from the least strict to the most: the order precedence reads.
var serviceRuleClassOrder = []ServiceRuleClass{ServiceRuleRead, ServiceRuleWrite, ServiceRuleSend, ServiceRuleTyped, ServiceRuleRefused}

// The methods service_call takes (§25.9's schema): identifiers.
var serviceCallMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// The segments a pattern writes for one segment and for any number of them, identifiers.
const (
	serviceRuleOneSegment  = "*"
	serviceRuleAnySegments = "**"
)

// A pattern's named segment, {name}, which matches one segment as * does.
var serviceRuleNamedSegmentPattern = regexp.MustCompile(`^\{[A-Za-z][A-Za-z0-9_]*\}$`)

// One rule of a definition's (§25.4's rules).
type ServiceRule struct {
	Class ServiceRuleClass `json:"class"`
	// The methods it names; none for every method. A typed rule names none.
	Methods []string `json:"methods,omitempty"`
	// The pattern, as the definition writes it.
	Path string `json:"path"`
	// The feature a call it classes needs; none for refused.
	Feature string `json:"feature,omitempty"`
	// For typed: the typed tools that own its paths, which use_tool names.
	Tools []string `json:"tools,omitempty"`

	// The pattern's segments, folded where the definition folds, * standing for {name}.
	segments []string
}

// What a call is by a definition's rules.
type ServiceClassification struct {
	Class ServiceRuleClass
	// The feature the call needs; empty for refused, and for a call the defaults class.
	Feature string
	// For typed: the tools to use instead.
	Tools []string
	// Whether a rule named the call: false where the defaults classed it.
	Ruled bool
}

// The call's class by self's rules (see the file header): method one of service_call's six, canonicalPath what
// ServiceCanonicalPath gave, which is what the call then sends. invalid_path for a path that is not canonical; refused
// for a method service_call does not take.
func (self *ServiceDefinition) Classify(method string, canonicalPath string) (*ServiceClassification, error) {
	if !slices.Contains(serviceCallMethods, method) {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "a method service_call does not take")
	}
	again, err := ServiceCanonicalPath(canonicalPath)
	if err != nil {
		return nil, err
	}
	if again != canonicalPath {
		return nil, serviceRefusal(ServiceCodeInvalidPath, nil, "a path that is not canonical")
	}
	matched := canonicalPath
	if self.PathsCaseInsensitive {
		matched = strings.ToLower(matched)
	}
	segments := strings.Split(matched[1:], "/")
	var best *ServiceRule
	for _, rule := range self.Rules {
		// a rule compiles when its definition is parsed; one that never was could only be skipped, which would let a
		// refused path through, so the call is refused instead
		if rule == nil || rule.segments == nil {
			return nil, serviceRefusal(ServiceCodeRefused, nil, "a definition whose rules were never checked")
		}
		if 0 < len(rule.Methods) && !slices.Contains(rule.Methods, method) {
			continue
		}
		if !serviceRuleMatch(rule.segments, segments) {
			continue
		}
		if best == nil || slices.Index(serviceRuleClassOrder, best.Class) < slices.Index(serviceRuleClassOrder, rule.Class) {
			best = rule
		}
	}
	if best == nil {
		class := ServiceRuleSend
		if method == "GET" || method == "HEAD" {
			class = ServiceRuleRead
		}
		return &ServiceClassification{Class: class}, nil
	}
	return &ServiceClassification{Class: best.Class, Feature: best.Feature, Tools: slices.Clone(best.Tools), Ruled: true}, nil
}

// Whether pattern's segments match path's: a literal exactly, * one segment, ** any number. The wildcard match's
// two-pointer walk, ** standing where a string glob's * would, so it runs in time linear in the two lengths' product
// at worst, whatever the pattern.
func serviceRuleMatch(pattern []string, path []string) bool {
	i, j := 0, 0
	anyAt, anyFrom := -1, 0
	for j < len(path) {
		switch {
		case i < len(pattern) && pattern[i] == serviceRuleAnySegments:
			anyAt, anyFrom = i, j
			i += 1
		case i < len(pattern) && (pattern[i] == serviceRuleOneSegment || pattern[i] == path[j]):
			i += 1
			j += 1
		case 0 <= anyAt:
			// the last ** takes one segment more
			i = anyAt + 1
			anyFrom += 1
			j = anyFrom
		default:
			return false
		}
	}
	for i < len(pattern) && pattern[i] == serviceRuleAnySegments {
		i += 1
	}
	return i == len(pattern)
}

// A rule's pattern as segments: refusing what is not one (see the file header), folding where fold says.
func serviceRuleSegments(pattern string, fold bool, settings *OauthSettings) ([]string, error) {
	if pattern == "" || pattern[0] != '/' {
		return nil, serviceDefinitionRefusal("a rule's path that does not start with /")
	}
	segments := strings.Split(pattern[1:], "/")
	if settings.RulePatternMaxSegmentCount < len(segments) {
		return nil, serviceDefinitionRefusal("a rule's path of more than %d segments", settings.RulePatternMaxSegmentCount)
	}
	for index, segment := range segments {
		switch {
		case segment == serviceRuleAnySegments:
			if 0 < index && segments[index-1] == serviceRuleAnySegments {
				return nil, serviceDefinitionRefusal("a rule's path with ** twice in a row")
			}
		case segment == serviceRuleOneSegment:
		case serviceRuleNamedSegmentPattern.MatchString(segment):
			segments[index] = serviceRuleOneSegment
		default:
			if strings.Contains(segment, serviceRuleOneSegment) {
				return nil, serviceDefinitionRefusal("a rule's path with * inside a segment")
			}
			canonical, err := ServiceCanonicalPath("/" + segment)
			if err != nil || canonical != "/"+segment {
				return nil, serviceDefinitionRefusal("a rule's path with a segment that is not canonical")
			}
			if fold {
				segments[index] = strings.ToLower(segment)
			}
		}
	}
	return segments, nil
}

// A rule's checks against its definition: a known class, its methods, its feature and tools; and its pattern compiled.
func (self *ServiceRule) check(definition *ServiceDefinition, settings *OauthSettings) error {
	if !slices.Contains(serviceRuleClassOrder, self.Class) {
		return serviceDefinitionRefusal("rules[] has a class this build does not know")
	}
	for index, method := range self.Methods {
		if !slices.Contains(serviceCallMethods, method) || slices.Contains(self.Methods[:index], method) {
			return serviceDefinitionRefusal("rules[] names a method service_call does not take, or one twice")
		}
	}
	switch self.Class {
	case ServiceRuleRefused:
		if self.Feature != "" || 0 < len(self.Tools) {
			return serviceDefinitionRefusal("a refused rule names a feature or tools")
		}
	case ServiceRuleTyped:
		if 0 < len(self.Methods) {
			return serviceDefinitionRefusal("a typed rule names methods: it owns every method on its paths")
		}
		feature := definition.Feature(self.Feature)
		if feature == nil || len(self.Tools) == 0 {
			return serviceDefinitionRefusal("a typed rule without a feature of its definition, or without tools")
		}
		for index, tool := range self.Tools {
			if !slices.Contains(feature.Tools, tool) || slices.Contains(self.Tools[:index], tool) {
				return serviceDefinitionRefusal("a typed rule names a tool its feature does not, or one twice")
			}
		}
	default:
		if definition.Feature(self.Feature) == nil || 0 < len(self.Tools) {
			return serviceDefinitionRefusal("a read, write or send rule without a feature of its definition, or with tools")
		}
	}
	segments, err := serviceRuleSegments(self.Path, definition.PathsCaseInsensitive, settings)
	if err != nil {
		return err
	}
	self.segments = segments
	return nil
}
