//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// The files under support/registry/ as this test reads them.
type testSupportLogRegistryFile struct {
	Version int `yaml:"version"`
	Buckets struct {
		Count    []*testSupportLogRegistryBucket `yaml:"count"`
		Duration []*testSupportLogRegistryBucket `yaml:"duration"`
		Size     []*testSupportLogRegistryBucket `yaml:"size"`
	} `yaml:"buckets"`
	Components []*struct {
		Name   string `yaml:"name"`
		Number int    `yaml:"number"`
	} `yaml:"components"`
	Enums  map[string]map[uint64]string `yaml:"enums"`
	Fields []*struct {
		Name   string `yaml:"name"`
		Number int    `yaml:"number"`
		Type   string `yaml:"type"`
		Enum   string `yaml:"enum"`
		Object string `yaml:"object"`
	} `yaml:"fields"`
	Codes []*struct {
		Component string   `yaml:"-"`
		Code      string   `yaml:"code"`
		Number    int      `yaml:"number"`
		Severity  string   `yaml:"severity"`
		Fields    []string `yaml:"fields"`
	} `yaml:"codes"`
}

// One bucket as the registry writes it.
type testSupportLogRegistryBucket struct {
	Label string  `yaml:"label"`
	Max   *uint64 `yaml:"max"`
}

func readTestSupportLogRegistryFile(t *testing.T, name string) *testSupportLogRegistryFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("support", "registry", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	file := &testSupportLogRegistryFile{}
	if err := decoder.Decode(file); err != nil {
		t.Fatal(err)
	}
	return file
}

// The compiled registry holds every assignment, type and bucket that the split source declares.
func TestSupportLogRegistryMatchesItsSource(t *testing.T) {
	file := readTestSupportLogRegistryFile(t, "common")
	if file.Enums == nil {
		file.Enums = map[string]map[uint64]string{}
	}
	for _, component := range file.Components {
		part := readTestSupportLogRegistryFile(t, component.Name)
		file.Version += part.Version
		maps.Copy(file.Enums, part.Enums)
		file.Fields = append(file.Fields, part.Fields...)
		for _, code := range part.Codes {
			code.Component = component.Name
			file.Codes = append(file.Codes, code)
		}
	}
	registry := supportLogRegistry
	if registry.version != file.Version || SupportLogRegistryVersion != file.Version {
		t.Errorf("version %d here, %d in the file", registry.version, file.Version)
	}
	for _, buckets := range []struct {
		name string
		have []supportLogBucket
		want []*testSupportLogRegistryBucket
	}{
		{name: "count", have: registry.countBuckets, want: file.Buckets.Count},
		{name: "duration", have: registry.durationBuckets, want: file.Buckets.Duration},
		{name: "size", have: registry.sizeBuckets, want: file.Buckets.Size},
	} {
		if len(buckets.have) != len(buckets.want) {
			t.Errorf("%d %s buckets here, %d in the file", len(buckets.have), buckets.name, len(buckets.want))
			continue
		}
		for i, want := range buckets.want {
			have := buckets.have[i]
			if have.label != want.Label || have.bounded != (want.Max != nil) || (want.Max != nil && have.max != *want.Max) {
				t.Errorf("%s bucket %d reads %+v", buckets.name, i, have)
			}
		}
	}
	components := map[string]SupportLogComponent{}
	for _, component := range file.Components {
		components[component.Name] = SupportLogComponent(component.Number)
		if registry.components[SupportLogComponent(component.Number)] != component.Name {
			t.Errorf("component %d reads %q", component.Number, registry.components[SupportLogComponent(component.Number)])
		}
	}
	if len(registry.components) != len(file.Components) {
		t.Errorf("%d components here, %d in the file", len(registry.components), len(file.Components))
	}
	if !maps.EqualFunc(registry.enums, file.Enums, maps.Equal[map[uint64]string]) {
		t.Errorf("enums %v here, %v in the file", registry.enums, file.Enums)
	}
	types := map[string]supportLogFieldType{
		"enum": supportLogFieldTypeEnum, "count": supportLogFieldTypeCount, "duration": supportLogFieldTypeDuration,
		"size": supportLogFieldTypeSize, "version": supportLogFieldTypeVersion, "boolean": supportLogFieldTypeBoolean,
		"token": supportLogFieldTypeToken,
	}
	fieldNumbers := map[string]SupportLogFieldNumber{}
	for _, field := range file.Fields {
		fieldNumbers[field.Name] = SupportLogFieldNumber(field.Number)
		row := registry.fields[SupportLogFieldNumber(field.Number)]
		if row == nil || row.name != field.Name || row.fieldType != types[field.Type] || row.enum != field.Enum || row.object != field.Object {
			t.Errorf("field %d reads %+v", field.Number, row)
		}
	}
	if len(registry.fields) != len(file.Fields) {
		t.Errorf("%d fields here, %d in the file", len(registry.fields), len(file.Fields))
	}
	severities := map[string]SupportLogSeverity{"info": SupportLogSeverityInfo, "degraded": SupportLogSeverityDegraded, "failed": SupportLogSeverityFailed}
	for _, code := range file.Codes {
		row := registry.codes[SupportLogCode(code.Number)]
		wantFields := []SupportLogFieldNumber{}
		for _, name := range code.Fields {
			wantFields = append(wantFields, fieldNumbers[name])
		}
		if row == nil || row.component != components[code.Component] || row.name != code.Code || row.severity != severities[code.Severity] ||
			!slices.Equal(row.fields, wantFields) {
			t.Errorf("code %d reads %+v", code.Number, row)
		}
	}
	if len(registry.codes) != len(file.Codes) {
		t.Errorf("%d codes here, %d in the file", len(registry.codes), len(file.Codes))
	}
}

// A segment in the v2 registry's numeric format. Literal frames keep the test independent of this writer.
func TestSupportLogReadsARingWrittenWithRegistryVersion2(t *testing.T) {
	frames, err := hex.DecodeString(
		"1dc0f895d80607020205010f323032362e31312e32342b31323334030601859e2b7d" +
			"0dc0f895d8060b0210010d0e0104d54fa72e" +
			"0dc0f895d80603020801020602027d118b75",
	)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	clock := newSupportLogTestClock()
	segment := filepath.Join(directory, "001795521600-000000.seg")
	if err := os.WriteFile(segment, append([]byte("urnetwork-support-log-v1\n"), frames...), 0o600); err != nil {
		t.Fatal(err)
	}

	log := openTestSupportLog(t, directory, nil, clock)
	bundle := testSupportLogBundle(t, log, nil)
	if version := bundle.Document.Header.Registry; version != SupportLogRegistryVersion || version <= 2 {
		t.Fatalf("bundle registry version = %d", version)
	}
	for _, want := range []struct {
		name     string
		severity string
		fields   map[string]any
	}{
		{name: "daemon.started", severity: "info", fields: map[string]any{"release": "2026.11.24+1234", "auto_spawned": true}},
		{name: "support.message_refused", severity: "degraded", fields: map[string]any{"refusal": "grant_required", "tier": "auto"}},
		{name: "support_log.segment_pruned", severity: "info", fields: map[string]any{"prune_reason": "size", "segments": "2-9"}},
	} {
		events := testSupportLogEvents(bundle.Document, want.name)
		if len(events) != 1 || events[0].Severity != want.severity || !maps.Equal(events[0].Fields, want.fields) {
			t.Errorf("%s reads %+v, want severity %s and fields %v", want.name, events, want.severity, want.fields)
		}
	}
}

// New enum IDs are sparse. A gap in the block is refused even when it lies between valid values.
func TestSupportLogEncodesAndRendersAComponentEnumNumber(t *testing.T) {
	const codeNumber SupportLogCode = 34010
	const fieldNumber SupportLogFieldNumber = 34011
	const enumValue uint32 = 34014
	table := *supportLogRegistry
	registry := composeSupportLogRegistry(&table, supportLogRegistryPart{
		enums: map[string]map[uint64]string{"storage_state": {34012: "pending", uint64(enumValue): "ready"}},
		fields: map[SupportLogFieldNumber]*supportLogFieldRow{
			fieldNumber: {name: "storage_state", fieldType: supportLogFieldTypeEnum, enum: "storage_state"},
		},
		codes: map[SupportLogCode]*supportLogCodeRow{
			codeNumber: {component: SupportLogComponentStorage, name: "ready", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{fieldNumber}},
		},
	})
	log := &SupportLog{registry: registry, settings: DefaultSupportSettings()}
	if _, refused := log.encodeEvent(1, codeNumber, []SupportLogField{supportLogEnumField(fieldNumber, enumValue-1)}); refused != 1 {
		t.Fatalf("refused %d fields for an unassigned enum number", refused)
	}
	frame, refused := log.encodeEvent(1, codeNumber, []SupportLogField{supportLogEnumField(fieldNumber, enumValue)})
	if refused != 0 {
		t.Fatalf("refused %d fields for a declared enum number", refused)
	}
	bodySize, headerSize := binary.Uvarint(frame)
	record, ok := log.decodeRecord(frame[headerSize : headerSize+int(bodySize)])
	if !ok {
		t.Fatal("failed to read the encoded record")
	}
	event := log.renderRecord(record, nil)
	if event == nil || event.Component != "storage" || event.Code != "ready" || event.Fields["storage_state"] != "ready" {
		t.Fatalf("the record renders %+v", event)
	}
}
