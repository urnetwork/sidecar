// The support log's registry (DESIGN-COMPUTE §28.7, QD-1693): its rules, and the Go it generates. Each component keeps its
// codes, fields and enums in a file of its own under support/registry, in a block of identifiers of its own, with a version
// of its own, so two components add events without touching each other's file. The check package holds the repository to
// it, and regenerates the root package's files when a developer asks (support_skill_notes.md).
package supportregistry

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

	"gopkg.in/yaml.v3"
)

// The registry's folder and files, and the generated files' names, below the module's folder.
const (
	Path            = "support/registry"
	CommonPath      = Path + "/common.yml"
	LegacyPath      = "support/registry.yml"
	GeneratedPath   = "support_log_registry.go"
	generatedPrefix = "support_log_registry_"

	// Component n starts issuing identifiers at n times this stride.
	identifierStride = 1000
)

// The field types and token objects §28.7 names.
var (
	fieldTypes   = []string{"enum", "count", "duration", "size", "version", "boolean", "token"}
	tokenObjects = []string{"sidecar", "repo", "run", "agent", "enclave", "entry", "request"}
	severities   = []string{"info", "degraded", "failed"}
	namePattern  = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	// The handwritten names a generated enum type must not take.
	reservedEnumNames = []string{
		"code", "component", "field", "field_number", "severity", "writer", "args", "bundle", "bundle_args",
		"bundle_host", "bundle_header", "bundle_event", "bundle_document", "manifest", "code_count", "codes",
		"or_none", "directory", "registry_version", "bundle_format", "bundle_open",
	}
)

// DefaultSupportSettings' EventMaxFieldCount, written again so the rules run while the root package is being regenerated.
const eventMaxFieldCount = 16

// The common file, and each component's by its name.
type Registry struct {
	Common     *Common
	Components map[string]*Part
}

// What either kind of file defines: its version, its enums by the numbers of their values, and its fields.
type Definitions struct {
	Version int                          `yaml:"version"`
	Enums   map[string]map[uint32]string `yaml:"enums"`
	Fields  []*Field                     `yaml:"fields"`
}

// common.yml.
type Common struct {
	Definitions Definitions  `yaml:",inline"`
	Buckets     *Buckets     `yaml:"buckets"`
	Components  []*Component `yaml:"components"`
}

// A component's own file.
type Part struct {
	Definitions Definitions `yaml:",inline"`
	Codes       []*Code     `yaml:"codes"`
}

// How a count, a duration and a size are told.
type Buckets struct {
	Count    []*Bucket `yaml:"count"`
	Duration []*Bucket `yaml:"duration"`
	Size     []*Bucket `yaml:"size"`
}

// One of them. The last of a list has no max.
type Bucket struct {
	Label string  `yaml:"label"`
	Max   *uint64 `yaml:"max"`
}

// A component's permanent number, which its block starts at.
type Component struct {
	Name   string `yaml:"name"`
	Number uint32 `yaml:"number"`
}

// A field an event may carry. An enum field names its enum, and a token field its object.
type Field struct {
	Name   string `yaml:"name"`
	Number uint32 `yaml:"number"`
	Type   string `yaml:"type"`
	Enum   string `yaml:"enum"`
	Object string `yaml:"object"`
}

// An event a component writes.
type Code struct {
	Code     string   `yaml:"code"`
	Number   uint32   `yaml:"number"`
	Severity string   `yaml:"severity"`
	Fields   []string `yaml:"fields"`
}

// The one file of version 2, frozen for its assignments.
type legacyRegistry struct {
	Version    int                 `yaml:"version"`
	Buckets    *Buckets            `yaml:"buckets"`
	Components []*Component        `yaml:"components"`
	Enums      map[string][]string `yaml:"enums"`
	Fields     []*Field            `yaml:"fields"`
	Codes      []*struct {
		Component string `yaml:"component"`
		Code      Code   `yaml:",inline"`
	} `yaml:"codes"`
}

// Decode exactly one document with known keys.
func readFile(root string, name string, target any) error {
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

// The registry as the module at root holds it, with every rule it breaks. Small fixtures may have no registry.
func Read(root string) (*Registry, []string) {
	directory := filepath.Join(root, Path)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		generated, _ := filepath.Glob(filepath.Join(root, generatedPrefix+"*.go"))
		generated = slices.DeleteFunc(generated, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
		if _, err := os.Stat(filepath.Join(root, GeneratedPath)); !errors.Is(err, os.ErrNotExist) || len(generated) != 0 {
			return nil, []string{fmt.Sprintf("generated support log code exists without %s", Path)}
		}
		return nil, nil
	}
	if err != nil {
		return nil, []string{fmt.Sprintf("reading %s: %v", Path, err)}
	}

	registry := &Registry{
		Common:     &Common{},
		Components: map[string]*Part{},
	}
	if err := readFile(root, CommonPath, registry.Common); err != nil {
		return nil, []string{fmt.Sprintf("reading %s: %v", CommonPath, err)}
	}

	declaredFiles := map[string]bool{"common.yml": true}
	componentNumbers := map[uint32]bool{}
	findings := []string{}
	for _, component := range registry.Common.Components {
		if component == nil || !namePattern.MatchString(component.Name) || declaredFiles[component.Name+".yml"] {
			findings = append(findings, fmt.Sprintf("%s holds an invalid or repeated component: %+v", CommonPath, component))
			continue
		}
		if component.Number == 0 || (uint64(component.Number)+1)*identifierStride-1 > math.MaxUint32 || componentNumbers[component.Number] {
			findings = append(findings, fmt.Sprintf("component %s's number %d is outside the identifier range, or is repeated", component.Name, component.Number))
		}
		componentNumbers[component.Number] = true
		name := component.Name + ".yml"
		declaredFiles[name] = true
		if !outputIsPortable(component.Name) {
			findings = append(findings, fmt.Sprintf("component %s would generate the reserved Go filename %s", component.Name, GeneratedComponentPath(component.Name)))
			continue
		}
		part := &Part{}
		if err := readFile(root, Path+"/"+name, part); err != nil {
			findings = append(findings, fmt.Sprintf("reading %s/%s: %v", Path, name, err))
			continue
		}
		registry.Components[component.Name] = part
	}
	for _, entry := range entries {
		if !declaredFiles[entry.Name()] {
			findings = append(findings, fmt.Sprintf("%s/%s has no component assignment in common.yml", Path, entry.Name()))
		}
	}

	legacy := &legacyRegistry{}
	if err := readFile(root, LegacyPath, legacy); err != nil && !errors.Is(err, os.ErrNotExist) {
		findings = append(findings, fmt.Sprintf("reading %s: %v", LegacyPath, err))
	}
	if len(findings) != 0 {
		return nil, findings
	}
	return registry, registry.findings(legacy)
}

// The sum of the versions is independent of which components move first.
func (self *Registry) Version() int {
	version := self.Common.Definitions.Version
	for _, part := range self.Components {
		version += part.Definitions.Version
	}
	return version
}

// Every rule the registry breaks, against itself and the assignments version 2 made.
func (self *Registry) findings(legacy *legacyRegistry) []string {
	findings := bucketFindings(self.Common.Buckets, legacy.Buckets)
	if self.Common.Definitions.Version < legacy.Version {
		findings = append(findings, fmt.Sprintf("common registry version %d must keep at least version %d", self.Common.Definitions.Version, legacy.Version))
	}

	// Version 2 used overlapping identifiers in separate categories and enum ordinals.
	// Only the exact old assignments may keep those numbers.
	legacyNumbers := map[string]uint32{}
	legacyFields := map[string]*Field{}
	legacyCodes := map[string]Code{}
	numbers := map[uint32]string{}
	rememberLegacy := func(name string, number uint32) {
		legacyNumbers[name] = number
		numbers[number] = "the version 2 registry"
	}
	for _, field := range legacy.Fields {
		if field == nil {
			findings = append(findings, fmt.Sprintf("%s has an empty legacy field", LegacyPath))
			continue
		}
		rememberLegacy("field "+field.Name, field.Number)
		legacyFields[field.Name] = field
	}
	for _, code := range legacy.Codes {
		if code == nil {
			findings = append(findings, fmt.Sprintf("%s has an empty legacy code", LegacyPath))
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
				findings = append(findings, fmt.Sprintf("%s's number %d differs from its version 2 number %d", name, number, previous))
			}
			delete(legacyNumbers, name)
			return
		}
		if number == 0 || number/identifierStride != componentNumber {
			findings = append(findings, fmt.Sprintf("%s's number %d is outside its component block %d", name, number, componentNumber))
		}
		if already := numbers[number]; already != "" {
			findings = append(findings, fmt.Sprintf("%s's number %d is already assigned to %s", name, number, already))
		}
		numbers[number] = name
	}

	enums := map[string]string{}
	fields := map[string]string{}
	enumUses := map[string]bool{}
	goNames := map[string]string{}
	checkGoName := func(name string, declaration string) {
		if other := goNames[name]; other != "" {
			findings = append(findings, fmt.Sprintf("%s and %s both generate %s", declaration, other, name))
		}
		goNames[name] = declaration
	}
	version := int64(0)
	checkDefinitions := func(owner string, componentNumber uint32, definitions Definitions) {
		if definitions.Version < 1 || math.MaxInt32-version < int64(definitions.Version) {
			findings = append(findings, fmt.Sprintf("%s has invalid registry version %d", owner, definitions.Version))
		} else {
			version += int64(definitions.Version)
		}
		for name, values := range definitions.Enums {
			if !namePattern.MatchString(name) || slices.Contains(reservedEnumNames, name) || enums[name] != "" {
				findings = append(findings, fmt.Sprintf("enum %q has an invalid or repeated name", name))
			}
			enums[name] = owner
			checkGoName(enumTypeName(name), "enum "+name)
			if len(values) == 0 {
				findings = append(findings, fmt.Sprintf("enum %s has no values", name))
			}
			for number, value := range values {
				label := "enum " + name + "." + value
				if !namePattern.MatchString(value) {
					findings = append(findings, fmt.Sprintf("%s is no snake_case name", label))
				}
				checkGoName(enumTypeName(name)+camel(value), label)
				checkNumber(label, number, componentNumber)
			}
		}
		for _, field := range definitions.Fields {
			if field == nil {
				findings = append(findings, fmt.Sprintf("%s has an empty field definition", owner))
				continue
			}
			if !namePattern.MatchString(field.Name) || fields[field.Name] != "" {
				findings = append(findings, fmt.Sprintf("field %q is no snake_case name, or is repeated", field.Name))
			}
			fields[field.Name] = owner
			checkGoName(FieldConstructorName(field.Name), "field "+field.Name)
			checkNumber("field "+field.Name, field.Number, componentNumber)
			if previous := legacyFields[field.Name]; previous != nil &&
				(previous.Type != field.Type || previous.Enum != field.Enum || previous.Object != field.Object) {
				findings = append(findings, fmt.Sprintf("field %s must keep its version 2 type", field.Name))
			}
			if !slices.Contains(fieldTypes, field.Type) {
				findings = append(findings, fmt.Sprintf("field %s's type %q is none of %s", field.Name, field.Type, strings.Join(fieldTypes, ", ")))
			}
			if (field.Type == "enum") != (field.Enum != "") {
				findings = append(findings, fmt.Sprintf("field %s must name an enum exactly when its type is enum", field.Name))
			} else if field.Enum != "" {
				if enums[field.Enum] != owner && enums[field.Enum] != "common" {
					findings = append(findings, fmt.Sprintf("field %s's enum %s is not declared in %s or common", field.Name, field.Enum, owner))
				}
				enumUses[field.Enum] = true
			}
			if (field.Type == "token") != (field.Object != "") {
				findings = append(findings, fmt.Sprintf("field %s must name an object exactly when its type is token", field.Name))
			} else if field.Object != "" && !slices.Contains(tokenObjects, field.Object) {
				findings = append(findings, fmt.Sprintf("field %s's object %q is none of %s", field.Name, field.Object, strings.Join(tokenObjects, ", ")))
			}
		}
	}

	checkDefinitions("common", 0, self.Common.Definitions)
	components := map[string]uint32{}
	for _, component := range self.Common.Components {
		owner := component.Name
		components[owner] = component.Number
		checkGoName(componentName(owner), "component "+owner)
		part := self.Components[owner]
		checkDefinitions(owner, component.Number, part.Definitions)
		for _, code := range part.Codes {
			if code == nil {
				findings = append(findings, fmt.Sprintf("%s has an empty code definition", owner))
				continue
			}
			key := owner + "." + code.Code
			if !namePattern.MatchString(code.Code) {
				findings = append(findings, fmt.Sprintf("code %q is no snake_case name", key))
			}
			checkGoName(CodeName(owner, code.Code), "code "+key)
			checkNumber("code "+key, code.Number, component.Number)
			if previous, exists := legacyCodes[key]; exists &&
				(previous.Severity != code.Severity || !slices.Equal(previous.Fields, code.Fields[:min(len(previous.Fields), len(code.Fields))])) {
				findings = append(findings, fmt.Sprintf("code %s must keep its version 2 severity and fields", key))
			}
			if !slices.Contains(severities, code.Severity) {
				findings = append(findings, fmt.Sprintf("code %s's severity %q is none of %s", key, code.Severity, strings.Join(severities, ", ")))
			}
			if eventMaxFieldCount < len(code.Fields) {
				findings = append(findings, fmt.Sprintf("code %s declares %d fields, past the ring's %d", key, len(code.Fields), eventMaxFieldCount))
			}
			seen := map[string]bool{}
			for _, field := range code.Fields {
				if fields[field] != owner && fields[field] != "common" || seen[field] {
					findings = append(findings, fmt.Sprintf("code %s's field %s is not declared in %s or common, or is repeated", key, field, owner))
				}
				seen[field] = true
			}
		}
	}
	for name := range enums {
		if !enumUses[name] {
			findings = append(findings, fmt.Sprintf("enum %s is no field's", name))
		}
	}
	for name := range legacyNumbers {
		findings = append(findings, fmt.Sprintf("%s is missing from the version 2 registry assignments", name))
	}
	for _, component := range legacy.Components {
		if component == nil {
			findings = append(findings, fmt.Sprintf("%s has an empty legacy component", LegacyPath))
			continue
		}
		if components[component.Name] != component.Number {
			findings = append(findings, fmt.Sprintf("component %s must keep its version 2 number %d", component.Name, component.Number))
		}
	}
	slices.Sort(findings)
	return findings
}

// Every rule the buckets break. They never change once version 2 has them.
func bucketFindings(groups *Buckets, legacy *Buckets) []string {
	if groups == nil {
		return []string{fmt.Sprintf("%s declares no buckets", CommonPath)}
	}
	previous := Buckets{}
	if legacy != nil {
		previous = *legacy
	}
	findings := []string{}
	for _, group := range []struct {
		name    string
		buckets []*Bucket
		old     []*Bucket
	}{
		{name: "count", buckets: groups.Count, old: previous.Count},
		{name: "duration", buckets: groups.Duration, old: previous.Duration},
		{name: "size", buckets: groups.Size, old: previous.Size},
	} {
		if legacy != nil && !slices.EqualFunc(group.buckets, group.old, sameBucket) {
			findings = append(findings, fmt.Sprintf("the %s buckets must keep their version 2 positions, labels and bounds", group.name))
		}
		if len(group.buckets) < 2 {
			findings = append(findings, fmt.Sprintf("the %s buckets need two at least", group.name))
			continue
		}
		labels := map[string]bool{}
		var previous *uint64
		for i, bucket := range group.buckets {
			last := i == len(group.buckets)-1
			switch {
			case bucket == nil:
				findings = append(findings, fmt.Sprintf("the %s buckets have an empty entry", group.name))
				continue
			case bucket.Label == "" || labels[bucket.Label]:
				findings = append(findings, fmt.Sprintf("the %s buckets' label %q is empty or repeated", group.name, bucket.Label))
			case last && bucket.Max != nil:
				findings = append(findings, fmt.Sprintf("the %s buckets' last, %q, has a max", group.name, bucket.Label))
			case !last && bucket.Max == nil:
				findings = append(findings, fmt.Sprintf("the %s buckets' %q has no max", group.name, bucket.Label))
			case bucket.Max != nil && previous != nil && *bucket.Max <= *previous:
				findings = append(findings, fmt.Sprintf("the %s buckets' %q does not rise past the one before", group.name, bucket.Label))
			}
			labels[bucket.Label] = true
			previous = bucket.Max
		}
	}
	return findings
}

// Whether two buckets have one label and one bound.
func sameBucket(a *Bucket, b *Bucket) bool {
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
func outputIsPortable(component string) bool {
	name := GeneratedComponentPath(component)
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

// The generated file of a component.
func GeneratedComponentPath(name string) string {
	return generatedPrefix + name + ".go"
}

// The exact generated paths belong to the component assignments.
func (self *Registry) GeneratedPaths() []string {
	paths := []string{GeneratedPath}
	for _, component := range self.Common.Components {
		paths = append(paths, GeneratedComponentPath(component.Name))
	}
	return paths
}
