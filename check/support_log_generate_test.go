//go:build sidecar_check

package check

import (
	"bytes"
	"errors"
	"fmt"
	"go/format"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// snake_case as a Go name's part.
func supportLogCamel(name string) string {
	parts := strings.Split(name, "_")
	for i, part := range parts {
		if part != "" {
			parts[i] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "")
}

func supportLogComponentName(component string) string {
	return "SupportLogComponent" + supportLogCamel(component)
}

func supportLogCodeName(component string, code string) string {
	return "SupportLogCode" + supportLogCamel(component) + supportLogCamel(code)
}

func supportLogFieldConstructorName(field string) string {
	return "SupportLogField" + supportLogCamel(field)
}

func supportLogFieldNumberName(field string) string {
	return "supportLogFieldNumber" + supportLogCamel(field)
}

func supportLogEnumTypeName(enum string) string {
	return "SupportLog" + supportLogCamel(enum)
}

// Generate all parts before writing any of them.
func generateSupportLogRegistry(registry *supportLogRegistry) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, component := range append([]*supportLogRegistryComponent{nil}, registry.common.Components...) {
		name := supportLogGeneratedPath
		if component != nil {
			name = supportLogGeneratedComponentPath(component.Name)
		}
		generated, err := generateSupportLogRegistryFile(registry, component)
		if err != nil {
			return nil, fmt.Errorf("generating %s: %w", name, err)
		}
		files[name] = generated
	}
	return files, nil
}

func generateSupportLogRegistryFile(registry *supportLogRegistry, component *supportLogRegistryComponent) ([]byte, error) {
	owner := "common"
	definitions := registry.common.Definitions
	var codes []*supportLogRegistryCode
	if component != nil {
		owner = component.Name
		definitions = registry.components[owner].Definitions
		codes = registry.components[owner].Codes
	}
	suffix := supportLogCamel(owner)

	out := &bytes.Buffer{}
	line := func(format string, arguments ...any) {
		fmt.Fprintf(out, format+"\n", arguments...)
	}
	line("// Code generated from %s/%s.yml by check/support_log_generate_test.go. DO NOT EDIT.", supportLogRegistryPath, owner)
	line("")
	line("//go:build !ios_extension && !sidecar_http")
	line("")
	line("package sidecar")
	line("")
	if slices.ContainsFunc(definitions.Fields, func(field *supportLogRegistryField) bool { return field.Type == "duration" }) {
		line("import \"time\"")
		line("")
	}
	line("const supportLogRegistryVersion%s = %d", suffix, definitions.Version)
	line("")
	if component == nil {
		versions := []string{"supportLogRegistryVersionCommon"}
		for _, item := range registry.common.Components {
			versions = append(versions, "supportLogRegistryVersion"+supportLogCamel(item.Name))
		}
		line("// The registry's version, which every bundle's header names.")
		line("const SupportLogRegistryVersion = %s", strings.Join(versions, " +\n\t"))
	} else {
		line("// The %s component.", owner)
		line("const %s SupportLogComponent = %d", supportLogComponentName(owner), component.Number)
	}
	if len(codes) != 0 {
		line("")
		line("const (")
		for _, code := range codes {
			declared := "no fields"
			if len(code.Fields) != 0 {
				declared = strings.Join(code.Fields, ", ")
			}
			line("\t// %s.%s, %s: %s", owner, code.Code, code.Severity, declared)
			line("\t%s SupportLogCode = %d", supportLogCodeName(owner, code.Code), code.Number)
		}
		line(")")
	}
	for _, name := range slices.Sorted(maps.Keys(definitions.Enums)) {
		typeName := supportLogEnumTypeName(name)
		values := definitions.Enums[name]
		line("")
		line("// The registry's enum %s.", name)
		line("type %s uint32", typeName)
		line("")
		line("const (")
		for _, number := range slices.Sorted(maps.Keys(values)) {
			line("\t%s%s %s = %d", typeName, supportLogCamel(values[number]), typeName, number)
		}
		line(")")
	}
	if len(definitions.Fields) != 0 {
		line("")
		line("const (")
		for _, field := range definitions.Fields {
			line("\t%s SupportLogFieldNumber = %d", supportLogFieldNumberName(field.Name), field.Number)
		}
		line(")")
	}
	for _, field := range definitions.Fields {
		name := supportLogFieldConstructorName(field.Name)
		number := supportLogFieldNumberName(field.Name)
		line("")
		switch field.Type {
		case "enum":
			line("// %s: one of %s's values.", field.Name, field.Enum)
			line("func %s(value %s) SupportLogField {", name, supportLogEnumTypeName(field.Enum))
			line("\treturn supportLogEnumField(%s, uint32(value))", number)
		case "count":
			line("// %s: a count, kept as its bucket.", field.Name)
			line("func %s(count int64) SupportLogField {", name)
			line("\treturn supportLogCountField(%s, count)", number)
		case "duration":
			line("// %s: a duration, kept as its bucket.", field.Name)
			line("func %s(duration time.Duration) SupportLogField {", name)
			line("\treturn supportLogDurationField(%s, duration)", number)
		case "size":
			line("// %s: a size in bytes, kept as its class.", field.Name)
			line("func %s(byteCount int64) SupportLogField {", name)
			line("\treturn supportLogSizeField(%s, byteCount)", number)
		case "version":
			line("// %s: a version, kept only once it passes its format check.", field.Name)
			line("func %s(version string) SupportLogField {", name)
			line("\treturn supportLogVersionField(%s, version)", number)
		case "boolean":
			line("// %s: true or false.", field.Name)
			line("func %s(value bool) SupportLogField {", name)
			line("\treturn supportLogBooleanField(%s, value)", number)
		case "token":
			line("// %s: the %s's id, kept only as an HMAC under the ring's key.", field.Name, field.Object)
			line("func %s(id []byte) SupportLogField {", name)
			line("\treturn supportLogTokenField(%s, id)", number)
		}
		line("}")
	}
	line("")
	line("var supportLogRegistryPart%s = supportLogRegistryPart{", suffix)
	if len(definitions.Enums) != 0 {
		line("\tenums: map[string]map[uint64]string{")
		for _, name := range slices.Sorted(maps.Keys(definitions.Enums)) {
			values := definitions.Enums[name]
			pairs := []string{}
			for _, number := range slices.Sorted(maps.Keys(values)) {
				pairs = append(pairs, fmt.Sprintf("%d: %s", number, strconv.Quote(values[number])))
			}
			line("\t\t%s: {%s},", strconv.Quote(name), strings.Join(pairs, ", "))
		}
		line("\t},")
	}
	if len(definitions.Fields) != 0 {
		line("\tfields: map[SupportLogFieldNumber]*supportLogFieldRow{")
		for _, field := range definitions.Fields {
			row := fmt.Sprintf("name: %s, fieldType: supportLogFieldType%s", strconv.Quote(field.Name), supportLogCamel(field.Type))
			if field.Enum != "" {
				row += ", enum: " + strconv.Quote(field.Enum)
			}
			if field.Object != "" {
				row += ", object: " + strconv.Quote(field.Object)
			}
			line("\t\t%s: {%s},", supportLogFieldNumberName(field.Name), row)
		}
		line("\t},")
	}
	if len(codes) != 0 {
		line("\tcodes: map[SupportLogCode]*supportLogCodeRow{")
		for _, code := range codes {
			numbers := []string{}
			for _, field := range code.Fields {
				numbers = append(numbers, supportLogFieldNumberName(field))
			}
			line("\t\t%s: {component: %s, name: %s, severity: SupportLogSeverity%s, fields: []SupportLogFieldNumber{%s}},",
				supportLogCodeName(owner, code.Code), supportLogComponentName(owner), strconv.Quote(code.Code), supportLogCamel(code.Severity), strings.Join(numbers, ", "))
		}
		line("\t},")
	}
	line("}")
	if component == nil {
		line("")
		line("var supportLogRegistry = composeSupportLogRegistry(&supportLogRegistryTable{")
		line("\tversion: SupportLogRegistryVersion,")
		for _, buckets := range []struct {
			name    string
			buckets []*supportLogRegistryBucket
		}{
			{name: "countBuckets", buckets: registry.common.Buckets.Count},
			{name: "durationBuckets", buckets: registry.common.Buckets.Duration},
			{name: "sizeBuckets", buckets: registry.common.Buckets.Size},
		} {
			line("\t%s: []supportLogBucket{", buckets.name)
			for _, bucket := range buckets.buckets {
				if bucket.Max == nil {
					line("\t\t{label: %s},", strconv.Quote(bucket.Label))
				} else {
					line("\t\t{label: %s, max: %d, bounded: true},", strconv.Quote(bucket.Label), *bucket.Max)
				}
			}
			line("\t},")
		}
		line("\tcomponents: map[SupportLogComponent]string{")
		for _, item := range registry.common.Components {
			line("\t\t%s: %s,", supportLogComponentName(item.Name), strconv.Quote(item.Name))
		}
		line("\t},")
		line("},")
		line("\tsupportLogRegistryPartCommon,")
		for _, item := range registry.common.Components {
			line("\tsupportLogRegistryPart%s,", supportLogCamel(item.Name))
		}
		line(")")
	}
	return format.Source(out.Bytes())
}

func (self *repository) supportLogRegistryFindings() []string {
	return self.supportLogGeneratedFindings(false)
}

func (self *repository) supportLogGeneratedFindings(regenerate bool) []string {
	registry, findings := self.supportLogRegistry()
	if registry == nil || len(findings) != 0 {
		return findings
	}
	generated, err := generateSupportLogRegistry(registry)
	if err != nil {
		return []string{err.Error()}
	}
	root, err := os.OpenRoot(self.moduleDirectory)
	if err != nil {
		return []string{findingf("opening the support log registry's module: %v", err)}
	}
	defer root.Close()

	updates := []string{}
	for _, name := range slices.Sorted(maps.Keys(generated)) {
		info, err := root.Lstat(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if regenerate {
				updates = append(updates, name)
			} else {
				findings = append(findings, findingf("reading %s: %v; regenerate the support log registry", name, err))
			}
			continue
		case err != nil:
			findings = append(findings, findingf("reading %s: %v", name, err))
			continue
		case !info.Mode().IsRegular():
			findings = append(findings, findingf("%s is not a regular generated file", name))
			continue
		}
		have, err := root.ReadFile(name)
		if err != nil {
			findings = append(findings, findingf("reading %s: %v", name, err))
			continue
		}
		want := generated[name]
		if bytes.Equal(have, want) {
			continue
		}
		switch {
		case !regenerate:
			findings = append(findings, findingf("%s is not what %s generates; regenerate the support log registry", name, supportLogRegistryPath))
		case !isSupportLogGeneratedOutput(name, have, want):
			findings = append(findings, findingf("%s does not belong to the support log registry generator", name))
		default:
			updates = append(updates, name)
		}
	}

	existing, err := filepath.Glob(filepath.Join(self.moduleDirectory, supportLogGeneratedPrefix+"*.go"))
	if err != nil {
		findings = append(findings, findingf("listing generated support log files: %v", err))
	}
	for _, path := range existing {
		name := filepath.Base(path)
		if _, exists := generated[name]; !exists && !strings.HasSuffix(name, "_test.go") {
			findings = append(findings, findingf("%s has no component in %s", name, supportLogRegistryPath))
		}
	}
	if len(findings) != 0 {
		return findings
	}
	for _, name := range updates {
		if err := writeSupportLogGeneratedOutput(root, name, generated[name]); err != nil {
			return []string{findingf("writing %s: %v", name, err)}
		}
	}
	return nil
}

func isSupportLogGeneratedOutput(name string, have []byte, want []byte) bool {
	header, _, _ := bytes.Cut(have, []byte("\n"))
	expected, _, _ := bytes.Cut(want, []byte("\n"))
	return bytes.Equal(header, expected) || name == supportLogGeneratedPath &&
		string(header) == "// Code generated from support/registry.yml by check/support_log_test.go. DO NOT EDIT."
}

// The rename replaces one complete file and does not follow links at the destination.
func writeSupportLogGeneratedOutput(root *os.Root, name string, data []byte) error {
	file, err := os.CreateTemp(root.Name(), ".support-log-registry-")
	if err != nil {
		return err
	}
	tempName := filepath.Base(file.Name())
	defer root.Remove(tempName)
	if err := file.Chmod(0o644); err != nil {
		file.Close()
		return err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return root.Rename(tempName, name)
}
