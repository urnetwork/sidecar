//go:build sidecar_check

package check

import (
	"bytes"
	"errors"
	"fmt"
	"go/build"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	supportLogRegistryPath    = "support/registry"
	supportLogCommonPath      = supportLogRegistryPath + "/common.yml"
	supportLogLegacyPath      = "support/registry.yml"
	supportLogGeneratedPath   = "support_log_registry.go"
	supportLogGeneratedPrefix = "support_log_registry_"

	// Component n starts issuing identifiers at n times this stride.
	supportLogIdentifierStride = 1000
)

// The field types and token objects §28.7 names.
var (
	supportLogFieldTypes   = []string{"enum", "count", "duration", "size", "version", "boolean", "token"}
	supportLogTokenObjects = []string{"sidecar", "repo", "run", "agent", "enclave", "entry", "request"}
	supportLogSeverities   = []string{"info", "degraded", "failed"}
	supportLogNamePattern  = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	// The handwritten names a generated enum type must not take.
	supportLogReservedEnumNames = []string{
		"code", "component", "field", "field_number", "severity", "writer", "args", "bundle", "bundle_args",
		"bundle_host", "bundle_header", "bundle_event", "bundle_document", "manifest", "code_count", "codes",
		"or_none", "directory", "registry_version", "bundle_format", "bundle_open",
	}
)

// DefaultSupportSettings' EventMaxFieldCount. The checker can run while the root package is being regenerated.
const supportLogEventMaxFieldCount = 16

type supportLogRegistry struct {
	common     *supportLogRegistryCommon
	components map[string]*supportLogRegistryComponentPart
}

type supportLogRegistryDefinitions struct {
	Version int                          `yaml:"version"`
	Enums   map[string]map[uint32]string `yaml:"enums"`
	Fields  []*supportLogRegistryField   `yaml:"fields"`
}

type supportLogRegistryCommon struct {
	Definitions supportLogRegistryDefinitions  `yaml:",inline"`
	Buckets     *supportLogRegistryBuckets     `yaml:"buckets"`
	Components  []*supportLogRegistryComponent `yaml:"components"`
}

type supportLogRegistryComponentPart struct {
	Definitions supportLogRegistryDefinitions `yaml:",inline"`
	Codes       []*supportLogRegistryCode     `yaml:"codes"`
}

type supportLogRegistryBuckets struct {
	Count    []*supportLogRegistryBucket `yaml:"count"`
	Duration []*supportLogRegistryBucket `yaml:"duration"`
	Size     []*supportLogRegistryBucket `yaml:"size"`
}

type supportLogRegistryBucket struct {
	Label string  `yaml:"label"`
	Max   *uint64 `yaml:"max"`
}

type supportLogRegistryComponent struct {
	Name   string `yaml:"name"`
	Number uint32 `yaml:"number"`
}

type supportLogRegistryField struct {
	Name   string `yaml:"name"`
	Number uint32 `yaml:"number"`
	Type   string `yaml:"type"`
	Enum   string `yaml:"enum"`
	Object string `yaml:"object"`
}

type supportLogRegistryCode struct {
	Code     string   `yaml:"code"`
	Number   uint32   `yaml:"number"`
	Severity string   `yaml:"severity"`
	Fields   []string `yaml:"fields"`
}

type supportLogLegacyRegistry struct {
	Version    int                            `yaml:"version"`
	Buckets    *supportLogRegistryBuckets     `yaml:"buckets"`
	Components []*supportLogRegistryComponent `yaml:"components"`
	Enums      map[string][]string            `yaml:"enums"`
	Fields     []*supportLogRegistryField     `yaml:"fields"`
	Codes      []*struct {
		Component string                 `yaml:"component"`
		Code      supportLogRegistryCode `yaml:",inline"`
	} `yaml:"codes"`
}

// Decode exactly one document with known keys.
func readSupportLogRegistryFile(root string, name string, target any) error {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s must contain exactly one document", name)
	}
	return nil
}

// The registry as the repository holds it. Small fixtures may have no registry.
func (self *repository) supportLogRegistry() (*supportLogRegistry, []string) {
	root := self.moduleDirectory
	directory := filepath.Join(root, supportLogRegistryPath)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		generated, _ := filepath.Glob(filepath.Join(root, supportLogGeneratedPrefix+"*.go"))
		generated = slices.DeleteFunc(generated, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
		if _, err := os.Stat(filepath.Join(root, supportLogGeneratedPath)); !errors.Is(err, os.ErrNotExist) || len(generated) != 0 {
			return nil, []string{findingf("generated support log code exists without %s", supportLogRegistryPath)}
		}
		return nil, nil
	}
	if err != nil {
		return nil, []string{findingf("reading %s: %v", supportLogRegistryPath, err)}
	}

	registry := &supportLogRegistry{
		common:     &supportLogRegistryCommon{},
		components: map[string]*supportLogRegistryComponentPart{},
	}
	if err := readSupportLogRegistryFile(root, supportLogCommonPath, registry.common); err != nil {
		return nil, []string{findingf("reading %s: %v", supportLogCommonPath, err)}
	}

	declaredFiles := map[string]bool{"common.yml": true}
	componentNumbers := map[uint32]bool{}
	findings := []string{}
	for _, component := range registry.common.Components {
		if component == nil || !supportLogNamePattern.MatchString(component.Name) || declaredFiles[component.Name+".yml"] {
			findings = append(findings, findingf("%s holds an invalid or repeated component: %+v", supportLogCommonPath, component))
			continue
		}
		if component.Number == 0 || (uint64(component.Number)+1)*supportLogIdentifierStride-1 > math.MaxUint32 || componentNumbers[component.Number] {
			findings = append(findings, findingf("component %s's number %d is outside the identifier range, or is repeated", component.Name, component.Number))
		}
		componentNumbers[component.Number] = true
		name := component.Name + ".yml"
		declaredFiles[name] = true
		if !supportLogComponentOutputIsPortable(component.Name) {
			findings = append(findings, findingf("component %s would generate the reserved Go filename %s", component.Name, supportLogGeneratedComponentPath(component.Name)))
			continue
		}
		part := &supportLogRegistryComponentPart{}
		if err := readSupportLogRegistryFile(root, supportLogRegistryPath+"/"+name, part); err != nil {
			findings = append(findings, findingf("reading %s/%s: %v", supportLogRegistryPath, name, err))
			continue
		}
		registry.components[component.Name] = part
	}
	for _, entry := range entries {
		if !declaredFiles[entry.Name()] {
			findings = append(findings, findingf("%s/%s has no component assignment in common.yml", supportLogRegistryPath, entry.Name()))
		}
	}

	legacy := &supportLogLegacyRegistry{}
	if err := readSupportLogRegistryFile(root, supportLogLegacyPath, legacy); err != nil && !errors.Is(err, os.ErrNotExist) {
		findings = append(findings, findingf("reading %s: %v", supportLogLegacyPath, err))
	}
	if len(findings) != 0 {
		return nil, findings
	}
	return registry, registry.findings(legacy)
}

// The sum of the versions is independent of which components move first.
func (self *supportLogRegistry) version() int {
	version := self.common.Definitions.Version
	for _, part := range self.components {
		version += part.Definitions.Version
	}
	return version
}

func (self *supportLogRegistry) findings(legacy *supportLogLegacyRegistry) []string {
	findings := supportLogBucketFindings(self.common.Buckets, legacy.Buckets)
	if self.common.Definitions.Version < legacy.Version {
		findings = append(findings, findingf("common registry version %d must keep at least version %d", self.common.Definitions.Version, legacy.Version))
	}

	// Version 2 used overlapping identifiers in separate categories and enum ordinals.
	// Only the exact old assignments may keep those numbers.
	legacyNumbers := map[string]uint32{}
	legacyFields := map[string]*supportLogRegistryField{}
	legacyCodes := map[string]supportLogRegistryCode{}
	numbers := map[uint32]string{}
	rememberLegacy := func(name string, number uint32) {
		legacyNumbers[name] = number
		numbers[number] = "the version 2 registry"
	}
	for _, field := range legacy.Fields {
		if field == nil {
			findings = append(findings, findingf("%s has an empty legacy field", supportLogLegacyPath))
			continue
		}
		rememberLegacy("field "+field.Name, field.Number)
		legacyFields[field.Name] = field
	}
	for _, code := range legacy.Codes {
		if code == nil {
			findings = append(findings, findingf("%s has an empty legacy code", supportLogLegacyPath))
			continue
		}
		name := code.Component + "." + code.Code.Code
		rememberLegacy("code "+name, code.Code.Number)
		legacyCodes[name] = code.Code
	}
	for name, values := range legacy.Enums {
		for i, value := range values {
			rememberLegacy("enum "+name+"."+value, uint32(i+1))
		}
	}
	checkNumber := func(name string, number uint32, componentNumber uint32) {
		if previous, exists := legacyNumbers[name]; exists {
			if number != previous {
				findings = append(findings, findingf("%s's number %d differs from its version 2 number %d", name, number, previous))
			}
			delete(legacyNumbers, name)
			return
		}
		if number == 0 || number/supportLogIdentifierStride != componentNumber {
			findings = append(findings, findingf("%s's number %d is outside its component block %d", name, number, componentNumber))
		}
		if already := numbers[number]; already != "" {
			findings = append(findings, findingf("%s's number %d is already assigned to %s", name, number, already))
		}
		numbers[number] = name
	}

	enums := map[string]string{}
	fields := map[string]string{}
	enumUses := map[string]bool{}
	goNames := map[string]string{}
	checkGoName := func(name string, declaration string) {
		if other := goNames[name]; other != "" {
			findings = append(findings, findingf("%s and %s both generate %s", declaration, other, name))
		}
		goNames[name] = declaration
	}
	version := int64(0)
	checkDefinitions := func(owner string, componentNumber uint32, definitions supportLogRegistryDefinitions) {
		if definitions.Version < 1 || math.MaxInt32-version < int64(definitions.Version) {
			findings = append(findings, findingf("%s has invalid registry version %d", owner, definitions.Version))
		} else {
			version += int64(definitions.Version)
		}
		for name, values := range definitions.Enums {
			if !supportLogNamePattern.MatchString(name) || slices.Contains(supportLogReservedEnumNames, name) || enums[name] != "" {
				findings = append(findings, findingf("enum %q has an invalid or repeated name", name))
			}
			enums[name] = owner
			checkGoName(supportLogEnumTypeName(name), "enum "+name)
			if len(values) == 0 {
				findings = append(findings, findingf("enum %s has no values", name))
			}
			for number, value := range values {
				label := "enum " + name + "." + value
				if !supportLogNamePattern.MatchString(value) {
					findings = append(findings, findingf("%s is no snake_case name", label))
				}
				checkGoName(supportLogEnumTypeName(name)+supportLogCamel(value), label)
				checkNumber(label, number, componentNumber)
			}
		}
		for _, field := range definitions.Fields {
			if field == nil {
				findings = append(findings, findingf("%s has an empty field definition", owner))
				continue
			}
			if !supportLogNamePattern.MatchString(field.Name) || fields[field.Name] != "" {
				findings = append(findings, findingf("field %q is no snake_case name, or is repeated", field.Name))
			}
			fields[field.Name] = owner
			checkGoName(supportLogFieldConstructorName(field.Name), "field "+field.Name)
			checkNumber("field "+field.Name, field.Number, componentNumber)
			if previous := legacyFields[field.Name]; previous != nil &&
				(previous.Type != field.Type || previous.Enum != field.Enum || previous.Object != field.Object) {
				findings = append(findings, findingf("field %s must keep its version 2 type", field.Name))
			}
			if !slices.Contains(supportLogFieldTypes, field.Type) {
				findings = append(findings, findingf("field %s's type %q is none of %s", field.Name, field.Type, strings.Join(supportLogFieldTypes, ", ")))
			}
			if (field.Type == "enum") != (field.Enum != "") {
				findings = append(findings, findingf("field %s must name an enum exactly when its type is enum", field.Name))
			} else if field.Enum != "" {
				if enums[field.Enum] != owner && enums[field.Enum] != "common" {
					findings = append(findings, findingf("field %s's enum %s is not declared in %s or common", field.Name, field.Enum, owner))
				}
				enumUses[field.Enum] = true
			}
			if (field.Type == "token") != (field.Object != "") {
				findings = append(findings, findingf("field %s must name an object exactly when its type is token", field.Name))
			} else if field.Object != "" && !slices.Contains(supportLogTokenObjects, field.Object) {
				findings = append(findings, findingf("field %s's object %q is none of %s", field.Name, field.Object, strings.Join(supportLogTokenObjects, ", ")))
			}
		}
	}

	checkDefinitions("common", 0, self.common.Definitions)
	components := map[string]uint32{}
	for _, component := range self.common.Components {
		owner := component.Name
		components[owner] = component.Number
		checkGoName(supportLogComponentName(owner), "component "+owner)
		part := self.components[owner]
		checkDefinitions(owner, component.Number, part.Definitions)
		for _, code := range part.Codes {
			if code == nil {
				findings = append(findings, findingf("%s has an empty code definition", owner))
				continue
			}
			key := owner + "." + code.Code
			if !supportLogNamePattern.MatchString(code.Code) {
				findings = append(findings, findingf("code %q is no snake_case name", key))
			}
			checkGoName(supportLogCodeName(owner, code.Code), "code "+key)
			checkNumber("code "+key, code.Number, component.Number)
			if previous, exists := legacyCodes[key]; exists &&
				(previous.Severity != code.Severity || !slices.Equal(previous.Fields, code.Fields[:min(len(previous.Fields), len(code.Fields))])) {
				findings = append(findings, findingf("code %s must keep its version 2 severity and fields", key))
			}
			if !slices.Contains(supportLogSeverities, code.Severity) {
				findings = append(findings, findingf("code %s's severity %q is none of %s", key, code.Severity, strings.Join(supportLogSeverities, ", ")))
			}
			if supportLogEventMaxFieldCount < len(code.Fields) {
				findings = append(findings, findingf("code %s declares %d fields, past the ring's %d", key, len(code.Fields), supportLogEventMaxFieldCount))
			}
			seen := map[string]bool{}
			for _, field := range code.Fields {
				if fields[field] != owner && fields[field] != "common" || seen[field] {
					findings = append(findings, findingf("code %s's field %s is not declared in %s or common, or is repeated", key, field, owner))
				}
				seen[field] = true
			}
		}
	}
	for name := range enums {
		if !enumUses[name] {
			findings = append(findings, findingf("enum %s is no field's", name))
		}
	}
	for name := range legacyNumbers {
		findings = append(findings, findingf("%s is missing from the version 2 registry assignments", name))
	}
	for _, component := range legacy.Components {
		if component == nil {
			findings = append(findings, findingf("%s has an empty legacy component", supportLogLegacyPath))
			continue
		}
		if components[component.Name] != component.Number {
			findings = append(findings, findingf("component %s must keep its version 2 number %d", component.Name, component.Number))
		}
	}
	slices.Sort(findings)
	return findings
}

func supportLogBucketFindings(groups *supportLogRegistryBuckets, legacy *supportLogRegistryBuckets) []string {
	if groups == nil {
		return []string{findingf("%s declares no buckets", supportLogCommonPath)}
	}
	previous := supportLogRegistryBuckets{}
	if legacy != nil {
		previous = *legacy
	}
	findings := []string{}
	for _, group := range []struct {
		name    string
		buckets []*supportLogRegistryBucket
		old     []*supportLogRegistryBucket
	}{
		{name: "count", buckets: groups.Count, old: previous.Count},
		{name: "duration", buckets: groups.Duration, old: previous.Duration},
		{name: "size", buckets: groups.Size, old: previous.Size},
	} {
		if legacy != nil && !slices.EqualFunc(group.buckets, group.old, sameSupportLogBucket) {
			findings = append(findings, findingf("the %s buckets must keep their version 2 positions, labels and bounds", group.name))
		}
		if len(group.buckets) < 2 {
			findings = append(findings, findingf("the %s buckets need two at least", group.name))
			continue
		}
		labels := map[string]bool{}
		var previous *uint64
		for i, bucket := range group.buckets {
			last := i == len(group.buckets)-1
			switch {
			case bucket == nil:
				findings = append(findings, findingf("the %s buckets have an empty entry", group.name))
				continue
			case bucket.Label == "" || labels[bucket.Label]:
				findings = append(findings, findingf("the %s buckets' label %q is empty or repeated", group.name, bucket.Label))
			case last && bucket.Max != nil:
				findings = append(findings, findingf("the %s buckets' last, %q, has a max", group.name, bucket.Label))
			case !last && bucket.Max == nil:
				findings = append(findings, findingf("the %s buckets' %q has no max", group.name, bucket.Label))
			case bucket.Max != nil && previous != nil && *bucket.Max <= *previous:
				findings = append(findings, findingf("the %s buckets' %q does not rise past the one before", group.name, bucket.Label))
			}
			labels[bucket.Label] = true
			previous = bucket.Max
		}
	}
	return findings
}

func sameSupportLogBucket(a *supportLogRegistryBucket, b *supportLogRegistryBucket) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Label != b.Label {
		return false
	}
	if a.Max == nil || b.Max == nil {
		return a.Max == b.Max
	}
	return *a.Max == *b.Max
}

// The generated file must be ordinary Go source on every build leg. A build context
// without a target detects implicit OS and architecture suffixes.
func supportLogComponentOutputIsPortable(component string) bool {
	name := supportLogGeneratedComponentPath(component)
	if strings.HasSuffix(name, "_test.go") {
		return false
	}
	context := build.Context{
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("package sidecar\n")), nil
		},
	}
	matches, err := context.MatchFile(".", name)
	return err == nil && matches
}

func supportLogGeneratedComponentPath(name string) string {
	return supportLogGeneratedPrefix + name + ".go"
}

// The exact generated paths belong to the component assignments.
func (self *supportLogRegistry) generatedPaths() []string {
	paths := []string{supportLogGeneratedPath}
	for _, component := range self.common.Components {
		paths = append(paths, supportLogGeneratedComponentPath(component.Name))
	}
	return paths
}

// The registry is well formed, and each generated file is byte-equal to its source.
func TestSupportLogRegistryIsCurrent(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	failFindings(t, "support log", repository.supportLogGeneratedFindings(os.Getenv("SIDECAR_REGENERATE_SUPPORT_LOG") == "1"))
}

// v1's component numbers are reserved even for components that have no events yet.
func TestSupportLogV1ComponentsStayReserved(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	registry, findings := repository.supportLogRegistry()
	failFindings(t, "support log", findings)
	if registry == nil || len(findings) != 0 {
		t.Fatalf("the support log registry is unavailable")
	}
	numbers := map[string]uint32{}
	for _, component := range registry.common.Components {
		numbers[component.Name] = component.Number
	}
	names := []string{
		"support_log", "daemon", "app", "support", "evs", "gkm", "config", "record", "directory",
		"bridge", "discovery", "listeners", "socket", "dns", "tls", "push", "mail", "calendar",
		"connections", "harness", "session", "safety", "gateway", "infer", "models", "websearch",
		"fetch", "attest", "git", "agents", "programs", "enclave", "ssh", "storage", "cloud",
		"compute", "vpn",
	}
	for index, name := range names {
		if want := uint32(index + 1); numbers[name] != want {
			t.Errorf("component %s's number = %d, want %d", name, numbers[name], want)
		}
	}
	if version := registry.version(); version < 39 {
		t.Errorf("support log registry version %d predates the split's version 39", version)
	}
}
