//go:build sidecar_check

package check

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const plantedSupportLogCommon = `version: 2
buckets:
  count:
    - {label: "0", max: 0}
    - {label: "1+"}
  duration:
    - {label: "<1s", max: 999}
    - {label: "1s+"}
  size:
    - {label: "0", max: 0}
    - {label: "1+"}
components:
  - {name: daemon, number: 1}
  - {name: app, number: 2}
fields:
  - {name: count, number: 40, type: count}
`

const plantedSupportLogDaemon = `version: 3
enums:
  stop_reason: {1004: idle, 1005: failed}
fields:
  - {name: stop_reason, number: 1000, type: enum, enum: stop_reason}
  - {name: run, number: 1001, type: token, object: run}
codes:
  - {code: started, number: 1002, severity: info, fields: [count]}
  - {code: stopped, number: 1003, severity: info, fields: [stop_reason, run]}
`

const plantedSupportLogApp = `version: 1
codes:
  - {code: started, number: 2000, severity: info, fields: []}
`

func plantSupportLogParts(t *testing.T, daemon string, app string) *fixture {
	t.Helper()
	fixture := newFixture(t)
	fixture.write(supportLogCommonPath, plantedSupportLogCommon)
	fixture.write(supportLogRegistryPath+"/daemon.yml", daemon)
	fixture.write(supportLogRegistryPath+"/app.yml", app)
	return fixture
}

func plantSupportLogWrite(t *testing.T, body string) *repository {
	t.Helper()
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	fixture.write("daemon_planted.go", "package sidecar\n\nfunc plantedWrite(log SupportLogWriter, id []byte, code SupportLogCode, fields []SupportLogField) {\n"+body+"\n}\n")
	return fixture.open()
}

func TestSupportLogRegistryFailsOnAPlantedRepeatedNumber(t *testing.T) {
	daemon := strings.Replace(plantedSupportLogDaemon, "name: run, number: 1001", "name: run, number: 1000", 1)
	fixture := plantSupportLogParts(t, daemon, plantedSupportLogApp)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "field run's number 1000 is already assigned to field stop_reason")
}

func TestSupportLogRegistryFailsWhenComponentsClaimOneNumber(t *testing.T) {
	app := strings.Replace(plantedSupportLogApp, "number: 2000", "number: 1002", 1)
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, app)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "code app.started's number 1002 is already assigned to code daemon.started",
		"code app.started's number 1002 is outside its component block 2")
}

func TestSupportLogRegistryFailsOnAnIdentifierOutsideItsBlock(t *testing.T) {
	daemon := strings.ReplaceAll(plantedSupportLogDaemon, "1004: idle", "2004: idle")
	fixture := plantSupportLogParts(t, daemon, plantedSupportLogApp)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "enum stop_reason.idle's number 2004 is outside its component block 1")
}

func TestSupportLogRegistryFailsOnAPlantedUndeclaredField(t *testing.T) {
	app := strings.Replace(plantedSupportLogApp, "fields: []", "fields: [run]", 1)
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, app)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "code app.started's field run is not declared in app or common, or is repeated")
}

func TestSupportLogRegistryFailsOnAPlantedFreeTextType(t *testing.T) {
	daemon := strings.Replace(plantedSupportLogDaemon, "type: token, object: run", "type: string", 1)
	fixture := plantSupportLogParts(t, daemon, plantedSupportLogApp)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, `field run's type "string" is none of enum, count, duration, size, version, boolean, token`)
}

func TestSupportLogRegistryRefusesAPlantedUnknownKey(t *testing.T) {
	app := plantedSupportLogApp + "messages: [free]\n"
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, app)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "field messages not found")
}

func TestSupportLogRegistryFailsOnAPlantedStaleGeneratedFile(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	repository := fixture.open()
	wantFindings(t, repository.supportLogGeneratedFindings(true))
	fixture.write(supportLogGeneratedComponentPath("app"), "package sidecar\n")
	wantFindings(t, repository.supportLogRegistryFindings(), "support_log_registry_app.go is not what support/registry generates")
}

func TestSupportLogRegistryFailsOnAGeneratedFileWithoutItsRegistry(t *testing.T) {
	fixture := newFixture(t)
	fixture.write(supportLogGeneratedComponentPath("app"), "package sidecar\n")
	wantFindings(t, fixture.open().supportLogRegistryFindings(), "generated support log code exists without support/registry")
}

func TestSupportLogGeneratedNamesMatchTheAnalyzers(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	registry, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings)
	generated, err := generateSupportLogRegistry(registry)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Join(strings.Fields(string(generated[supportLogGeneratedComponentPath("daemon")])), " ")
	for _, name := range []string{"SupportLogCodeDaemonStarted SupportLogCode = 1002", "func SupportLogFieldRun(id []byte) SupportLogField", "SupportLogStopReasonIdle SupportLogStopReason = 1004"} {
		if !strings.Contains(words, name) {
			t.Errorf("the generated file lacks %q", name)
		}
	}
}

func TestSupportLogRegistryVersionsAddWithoutRewritingOtherParts(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	repository := fixture.open()
	read := func(wantVersion int) map[string][]byte {
		t.Helper()
		registry, findings := repository.supportLogRegistry()
		wantFindings(t, findings)
		if version := registry.version(); version != wantVersion {
			t.Fatalf("registry version = %d, want %d", version, wantVersion)
		}
		wantFindings(t, repository.supportLogGeneratedFindings(true))
		files := map[string][]byte{}
		for _, name := range registry.generatedPaths() {
			data, err := os.ReadFile(filepath.Join(repository.moduleDirectory, name))
			if err != nil {
				t.Fatal(err)
			}
			files[name] = data
		}
		wantFindings(t, repository.supportLogRegistryFindings())
		return files
	}
	compare := func(previous map[string][]byte, current map[string][]byte, component string) {
		t.Helper()
		for name, data := range previous {
			if changed := !bytes.Equal(data, current[name]); changed != (name == supportLogGeneratedComponentPath(component)) {
				t.Errorf("%s changed = %t after editing %s", name, changed, component)
			}
		}
	}
	original := read(6)
	daemon := strings.Replace(plantedSupportLogDaemon, "version: 3", "version: 4", 1) +
		"  - {code: waiting, number: 1006, severity: info}\n"
	fixture.write(supportLogRegistryPath+"/daemon.yml", daemon)
	afterDaemon := read(7)
	compare(original, afterDaemon, "daemon")
	app := strings.Replace(plantedSupportLogApp, "version: 1", "version: 2", 1) +
		"  - {code: waiting, number: 2001, severity: info}\n"
	fixture.write(supportLogRegistryPath+"/app.yml", app)
	afterBoth := read(8)
	compare(afterDaemon, afterBoth, "app")

	reversed := plantSupportLogParts(t, plantedSupportLogDaemon, app)
	wantFindings(t, reversed.open().supportLogGeneratedFindings(true))
	reversed.write(supportLogRegistryPath+"/daemon.yml", daemon)
	registry, findings := reversed.open().supportLogRegistry()
	wantFindings(t, findings)
	generated, err := generateSupportLogRegistry(registry)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterBoth, generated) {
		t.Fatal("the registry depends on the order in which its components changed")
	}
}
