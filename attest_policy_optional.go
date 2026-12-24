//go:build !ios_extension && !sidecar_http

// The compute policy's optional lines (DESIGN-COMPUTE §5.4): the one place where a policy may hold a line that a device
// from before that line's reader doesn't know. Everywhere else a member this build doesn't know refuses the whole
// policy (attest_policy.go), which is right for a line that takes something away, and would lock every released device
// out of each newer policy for one that only offers something new.
//
//	"optional": {"enclaves": {...}}
//
// An optional line may only offer something: without the line, or with one this build can't read, what it offers is
// refused. So a device that ignores a line can do less than its signer meant and never more. What holds a line to that:
//
//   - a device refuses a policy whose optional member repeats the name of a line of the policy itself, so no revocation,
//     TCB rule or withdrawal can be written where a device may skip it;
//   - the pipeline signs only the names in computePolicyOptionalReaders, the list the signing tool and every device
//     share, each of which says what stays refused without it, and only as that line's own reader takes it
//     (ComputePolicyBuilder.checkOptional).
//
// A device can't tell that a line it doesn't know is a restriction written there by mistake: only the pipeline can. So
// it says which lines it ignores, in its log and in ur doctor. A restriction is a member of the policy itself, which an
// older device refuses whole.

package sidecar

import (
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// The optional lines by name, each the raw JSON object the verified document holds.
type ComputePolicyOptionalLines map[string]json.RawMessage

// The type ComputePolicyOptionalLines, whose member names the strict walk takes as they come.
var computePolicyOptionalType = reflect.TypeFor[ComputePolicyOptionalLines]()

// A name a line of the policy may have: lowercase words joined by underscores, as every member's is.
var computePolicyLinePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// One optional line this build reads.
type computePolicyOptionalReader struct {
	// What a device refuses where its policy holds no such line, or one it can't read. A line that takes something away
	// has no such answer, and is a member of the policy itself.
	refusedWithout string
	// Reads the line strictly into the policy. An error leaves the policy without it.
	read func(policy *ComputePolicy, raw json.RawMessage, settings *AttestSettings) error
}

// The optional lines this build reads, by name, which are the ones it signs.
var computePolicyOptionalReaders = map[string]*computePolicyOptionalReader{
	EnclavePolicyLineName: {
		refusedWithout: "creating or starting an enclave at a provider that shows no evidence of its own",
		read:           readEnclavePolicyLine,
	},
}

// The names of the policy's own members, which no optional line may have.
var computePolicyLineNames = computePolicyMemberNames(reflect.TypeFor[ComputePolicy]())

// The JSON names a struct declares.
func computePolicyMemberNames(target reflect.Type) map[string]bool {
	names := map[string]bool{}
	for i := range target.NumField() {
		field := target.Field(i)
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); field.IsExported() && name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}

// The optional object whose '{' was read: each name once, none a line of the policy itself, each value under the raw
// lines' rules.
func (self *computePolicyJsonWalk) optional(path string, depth int) error {
	seen := map[string]bool{}
	for count := 0; self.decoder.More(); count += 1 {
		if self.settings.PolicyMaxListCount <= count {
			return computePolicyFormatError("%s holds more than %d members", computePolicyPathName(path), self.settings.PolicyMaxListCount)
		}
		token, err := self.decoder.Token()
		if err != nil {
			return computePolicyFormatError("%s is not json", computePolicyPathName(path))
		}
		name, ok := token.(string)
		if !ok || self.settings.PolicyMaxIdByteCount < len(name) || !computePolicyLinePattern.MatchString(name) {
			return computePolicyFormatError("%s has a member that is not named as a line is", computePolicyPathName(path))
		}
		if computePolicyLineNames[name] {
			return computePolicyFormatError("%s holds %s, which is a line of the policy itself", computePolicyPathName(path), name)
		}
		if seen[name] {
			return computePolicyFormatError("%s has a member written twice", computePolicyPathName(path))
		}
		seen[name] = true
		if err := self.raw(path+"."+name, depth+1, true); err != nil {
			return err
		}
	}
	if _, err := self.decoder.Token(); err != nil {
		return computePolicyFormatError("%s is not json", computePolicyPathName(path))
	}
	return nil
}

// Reads every optional line this build knows, once, as the policy is parsed. One that doesn't read leaves the policy
// without it, so what it offers stays refused while the policy's other lines take effect.
func (self *ComputePolicy) readOptional(settings *AttestSettings) {
	for _, name := range slices.Sorted(maps.Keys(self.Optional)) {
		reader := computePolicyOptionalReaders[name]
		if reader == nil || reader.read(self, self.Optional[name], settings) != nil {
			self.ignoredOptional = append(self.ignoredOptional, name)
		}
	}
}

// The names of the optional lines this build ignores: those it doesn't know and those it can't read. In order of name.
func (self *ComputePolicy) IgnoredOptionalLines() []string {
	return slices.Clone(self.ignoredOptional)
}

// Refuses an optional line the pipeline must not sign: one this release has no reader for, or one its reader refuses.
func (self *ComputePolicyBuilder) checkOptional(policy *ComputePolicy) error {
	for _, name := range slices.Sorted(maps.Keys(policy.Optional)) {
		reader := computePolicyOptionalReaders[name]
		if reader == nil || reader.refusedWithout == "" {
			return computePolicyBuildError(errComputePolicyBuildOptional, "%s is no optional line this release reads", name)
		}
		if err := reader.read(&ComputePolicy{}, policy.Optional[name], self.settings.Attest); err != nil {
			return computePolicyBuildError(errComputePolicyBuildFormat, "the optional line %s does not parse as its reader takes it: %s", name, err)
		}
	}
	return nil
}
