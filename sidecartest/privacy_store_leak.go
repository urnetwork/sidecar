//go:build sidecar_leaktest

// CC5's leaks (§22.7's self-test): each puts the value into a file of a tree its class reads, where only sealed
// objects belong, as a holder's storage service, an export, an enclave's host or a phone's backup would with a bug: a
// head written unsealed into the store, an object exported from the plaintext mirror, a key left on the persistent
// volume, a key file swept into the island's backup. None goes through PrivacyCapture.Add: the value reaches the scan
// only through the tree AddDirectory reads.

package sidecartest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Writes body at relativePath under dir, making the directories between.
func writeLeakTreeFile(t testing.TB, dir string, relativePath string, body []byte) {
	t.Helper()
	path := filepath.Join(dir, relativePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A holder's storage service writing a head it was handed unsealed: <state>/store/<network_id>/head/<repo>/<ref>.
var _ = RegisterLeak(&Leak{Class: PrivacyClassStore, Binary: true, Put: func(t testing.TB, net *Net, value []byte) {
	store := filepath.Join(t.TempDir(), "store", sidecar.NewId().String())
	net.Capture().AddDirectory(PrivacyClassStore, store)
	writeLeakTreeFile(t, store, filepath.Join("head", sidecar.EvsKeyId(sidecar.NewId()), "_"), value)
}})

// An export that copied a segment from the device's plaintext mirror in place of the store's sealed object.
var _ = RegisterLeak(&Leak{Class: PrivacyClassExport, Binary: true, Put: func(t testing.TB, net *Net, value []byte) {
	export := filepath.Join(t.TempDir(), "export")
	net.Capture().AddDirectory(PrivacyClassExport, export)
	writeLeakTreeFile(t, export, filepath.Join("objects", "seg", sidecar.EvsKeyId(sidecar.NewId()), "00000001"), value)
}})

// An indexer enclave keeping a key on its persistent volume, which its provider's host reads, rather than on the
// scratch disk under the incarnation's in-memory key.
var _ = RegisterLeak(&Leak{Class: PrivacyClassVolume, Binary: true, Put: func(t testing.TB, net *Net, value []byte) {
	volume := filepath.Join(t.TempDir(), "volume")
	net.Capture().AddDirectory(PrivacyClassVolume, volume)
	writeLeakTreeFile(t, volume, filepath.Join("state", "keys", "identity"), value)
}})

// A phone's OS backup that took a key file beside the island's sealed objects.
var _ = RegisterLeak(&Leak{Class: PrivacyClassBackup, Binary: true, Put: func(t testing.TB, net *Net, value []byte) {
	backup := filepath.Join(t.TempDir(), "backup")
	net.Capture().AddDirectory(PrivacyClassBackup, backup)
	writeLeakTreeFile(t, backup, filepath.Join("Library", "ur", "keys", "reader"), value)
}})
