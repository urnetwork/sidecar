//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The bridge the enrolled archive tests (program_agentx_vault_test.go, program_agentx_work_vault_test.go) reach the
// .agentx entry through: an enrolled device on the native sealed store whose archive staging the test observes, and
// the entry's export, preview and import.
// Tests only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An enrolled device on a native sealed store, and what its archive staging wrote.
type AgentxHostForTest struct {
	Host      *Sidecar
	backend   *testAgentxStageBackend
	network   Id
	canary    []byte
	plaintext int
}

// Enrolls writer on a fresh native store with memoryByteCount as its archive working set. A staged file holding
// canary as plaintext is counted.
func EnrolledAgentxHostForTest(t *testing.T, writer Id, seed []byte, clock Clock, memoryByteCount int64, canary string) *AgentxHostForTest {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	observed := &testAgentxStageBackend{osStoreBackend: backend.(*osStoreBackend)}
	network := NewId()
	host := enrolledStandingHostOn(t, network, writer, seed, clock, newInstanceOn(t, observed, newFakeKeyStore()))
	program := *host.settings.Program
	program.ArchiveMemoryMaxByteCount = memoryByteCount
	host.settings.Program = &program
	archiveHost := &AgentxHostForTest{Host: host, backend: observed, network: network, canary: []byte(canary)}
	observed.afterRename = func(name string) error {
		data, err := os.ReadFile(filepath.Join(observed.directory, filepath.FromSlash(name)))
		if err != nil || len(data) == 0 || bytes.Contains(data, archiveHost.canary) {
			archiveHost.plaintext += 1
		}
		return nil
	}
	return archiveHost
}

// Writes program's archive to output through the device's bounded entry.
func (self *AgentxHostForTest) Export(ctx context.Context, output io.Writer, program *Program, created time.Time) error {
	return self.Host.writeProgramAgentx(ctx, output, program, created, nil)
}

// Reads an archive through the device's bounded entry and answers its checked definition and the file's SHA-256.
func (self *AgentxHostForTest) Import(ctx context.Context, input io.Reader) (*Program, [sha256.Size]byte, error) {
	archive, err := self.Host.readProgramAgentx(ctx, input)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return archive.definition, archive.sourceSha256, nil
}

// Reads an archive for review through the device's bounded entry and answers its checked definition, its declared
// starting plan and the execution digest a standing approval of that definition covers (nil when it can have none).
func (self *AgentxHostForTest) Preview(ctx context.Context, input io.Reader) (*Program, *AgentWorkPlan, *[sha256.Size]byte, error) {
	preview, err := self.Host.previewProgramAgentx(ctx, input)
	if err != nil {
		return nil, nil, nil, err
	}
	return preview.archive.definition, preview.declaredWork, preview.executionSha256, nil
}

// Payloads moved into the network's archive staging so far.
func (self *AgentxHostForTest) Spills() int {
	return self.backend.stageRenames
}

// Staged files that were unreadable, empty or held the canary as plaintext.
func (self *AgentxHostForTest) PlaintextSpills() int {
	return self.plaintext
}

// Fails unless the network's archive staging holds no operation's directory.
func (self *AgentxHostForTest) RequireStagingRemoved(t *testing.T) {
	t.Helper()
	directory := filepath.Join(self.backend.directory, networkTreeName, self.network.String(), networkScratchName,
		agentxStagingDirectory)
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("archive staging kept %d entries: %v", len(entries), err)
	}
}

// The archive the in-memory writer makes of program.
func EncodeAgentxForTest(program *Program, created time.Time) ([]byte, error) {
	return encodeAgentxDefinition(program, created, nil)
}
