//go:build sidecar_check

package check

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/supportregistry"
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
	fixture.write(supportregistry.CommonPath, plantedSupportLogCommon)
	fixture.write(supportregistry.Path+"/daemon.yml", daemon)
	fixture.write(supportregistry.Path+"/app.yml", app)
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
	fixture.write(supportregistry.GeneratedComponentPath("app"), "package sidecar\n")
	wantFindings(t, repository.supportLogGeneratedFindings(false), "support_log_registry_app.go is not what support/registry generates")
}

func TestSupportLogRegistryFailsOnAGeneratedFileWithoutItsRegistry(t *testing.T) {
	fixture := newFixture(t)
	fixture.write(supportregistry.GeneratedComponentPath("app"), "package sidecar\n")
	wantFindings(t, fixture.open().supportLogGeneratedFindings(false), "generated support log code exists without support/registry")
}

func TestSupportLogGeneratedNamesMatchTheAnalyzers(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	registry, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings)
	generated, err := supportregistry.Generate(registry)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Join(strings.Fields(string(generated[supportregistry.GeneratedComponentPath("daemon")])), " ")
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
		if version := registry.Version(); version != wantVersion {
			t.Fatalf("registry version = %d, want %d", version, wantVersion)
		}
		wantFindings(t, repository.supportLogGeneratedFindings(true))
		files := map[string][]byte{}
		for _, name := range registry.GeneratedPaths() {
			data, err := os.ReadFile(filepath.Join(repository.moduleDirectory, name))
			if err != nil {
				t.Fatal(err)
			}
			files[name] = data
		}
		wantFindings(t, repository.supportLogGeneratedFindings(false))
		return files
	}
	compare := func(previous map[string][]byte, current map[string][]byte, component string) {
		t.Helper()
		for name, data := range previous {
			if changed := !bytes.Equal(data, current[name]); changed != (name == supportregistry.GeneratedComponentPath(component)) {
				t.Errorf("%s changed = %t after editing %s", name, changed, component)
			}
		}
	}
	original := read(6)
	daemon := strings.Replace(plantedSupportLogDaemon, "version: 3", "version: 4", 1) +
		"  - {code: waiting, number: 1006, severity: info}\n"
	fixture.write(supportregistry.Path+"/daemon.yml", daemon)
	afterDaemon := read(7)
	compare(original, afterDaemon, "daemon")
	app := strings.Replace(plantedSupportLogApp, "version: 1", "version: 2", 1) +
		"  - {code: waiting, number: 2001, severity: info}\n"
	fixture.write(supportregistry.Path+"/app.yml", app)
	afterBoth := read(8)
	compare(afterDaemon, afterBoth, "app")

	reversed := plantSupportLogParts(t, plantedSupportLogDaemon, app)
	wantFindings(t, reversed.open().supportLogGeneratedFindings(true))
	reversed.write(supportregistry.Path+"/daemon.yml", daemon)
	registry, findings := reversed.open().supportLogRegistry()
	wantFindings(t, findings)
	generated, err := supportregistry.Generate(registry)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterBoth, generated) {
		t.Fatal("the registry depends on the order in which its components changed")
	}
}

func TestSupportLogRegistryRefusesLegacyBucketChanges(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	fixture.write(supportregistry.LegacyPath, plantedSupportLogCommon)
	edited := strings.Replace(plantedSupportLogCommon, "max: 999", "max: 1999", 1)
	edited = strings.Replace(edited, "size:\n    - {label: \"0\", max: 0}", "size:\n    - {label: \"empty\", max: 0}", 1)
	fixture.write(supportregistry.CommonPath, edited)
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "duration buckets must keep their version 2 positions, labels and bounds",
		"size buckets must keep their version 2 positions, labels and bounds")
}

func TestSupportLogRegistryRefusesAVersionBelowItsLegacyCommonVersion(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	fixture.write(supportregistry.LegacyPath, plantedSupportLogCommon)
	fixture.write(supportregistry.CommonPath, strings.Replace(plantedSupportLogCommon, "version: 2", "version: 1", 1))
	_, findings := fixture.open().supportLogRegistry()
	wantFindings(t, findings, "common registry version 1 must keep at least version 2")
}

func TestSupportLogRegistryRefusesReservedGoFilenames(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	common := strings.Replace(plantedSupportLogCommon, "fields:\n", "  - {name: test, number: 3}\n  - {name: bridge_linux, number: 4}\nfields:\n", 1)
	fixture.write(supportregistry.CommonPath, common)
	fixture.write(supportregistry.Path+"/test.yml", "version: 1\n")
	fixture.write(supportregistry.Path+"/bridge_linux.yml", "version: 1\n")
	const handwritten = "package sidecar\n"
	fixture.write("support_log_registry_test.go", handwritten)
	repository := fixture.open()
	wantFindings(t, repository.supportLogGeneratedFindings(true),
		"component test would generate the reserved Go filename support_log_registry_test.go",
		"component bridge_linux would generate the reserved Go filename support_log_registry_bridge_linux.go")
	have, err := os.ReadFile(filepath.Join(repository.moduleDirectory, "support_log_registry_test.go"))
	if err != nil || string(have) != handwritten {
		t.Fatalf("regeneration changed the handwritten test: %v", err)
	}
}

func TestSupportLogRegenerationRefusesUnownedOutputDestinations(t *testing.T) {
	const handwritten = "package sidecar\n"
	for _, symlink := range []bool{false, true} {
		fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
		repository := fixture.open()
		output := supportregistry.GeneratedComponentPath("daemon")
		target := output
		finding := output + " does not belong to the support log registry generator"
		if symlink {
			target = "another_file.go"
			finding = output + " is not a regular generated file"
			if err := os.Symlink(target, filepath.Join(repository.moduleDirectory, output)); err != nil {
				t.Fatal(err)
			}
		}
		fixture.write(target, handwritten)
		wantFindings(t, repository.supportLogGeneratedFindings(true), finding)
		have, err := os.ReadFile(filepath.Join(repository.moduleDirectory, target))
		if err != nil || string(have) != handwritten {
			t.Fatalf("regeneration changed %s: %v", target, err)
		}
		if _, err := os.Lstat(filepath.Join(repository.moduleDirectory, supportregistry.GeneratedPath)); !os.IsNotExist(err) {
			t.Fatalf("regeneration wrote a file before finishing preflight: %v", err)
		}
	}
}

func TestSupportLogGeneratedFilesParticipateInHygiene(t *testing.T) {
	fixture := plantSupportLogParts(t, plantedSupportLogDaemon, plantedSupportLogApp)
	repository := fixture.open()
	wantFindings(t, repository.supportLogGeneratedFindings(true))
	fixture.write("support_log_registry_test.go", "package sidecar\n\nfunc TestSupportLogRegistryMatchesItsSource() {}\n")
	wantFindings(t, fixture.open().unregeneratedFindings(t))

	fixture.write("support_log_registry_stray.go", "// Code generated by a planted check. DO NOT EDIT.\n\npackage sidecar\n")
	wantFindings(t, fixture.open().unregeneratedFindings(t), "support_log_registry_stray.go is generated, and this rule has no way to regenerate it")
}
