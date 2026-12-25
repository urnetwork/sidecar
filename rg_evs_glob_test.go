//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// A slash glob of ur rg over an evs ref.

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A glob with a slash counts from the ref's root, whatever its address, as ripgrep's counts from the folder it runs in.
func TestRgEvsSlashGlobsCountFromTheRefRoot(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for _, name := range []string{"docs/a.md", "src/docs/b.md", "vendor/dep/c.go"} {
		world.write(t, name, "needle\n", false)
	}
	const root = "ur://fixture/repo"
	const docs, nested, vendor = root + "/docs/a.md:needle\n", root + "/src/docs/b.md:needle\n", root + "/vendor/dep/c.go:needle\n"
	for _, cell := range []struct {
		argv []string
		want string
	}{
		{argv: []string{"-g", "docs/**", "needle", root}, want: docs},
		{argv: []string{"-g", "/docs/**", "needle", root}, want: docs},
		{argv: []string{"-g", "!vendor/**", "needle", root}, want: docs + nested},
		{argv: []string{"-g", "**/docs/*.md", "needle", root}, want: docs + nested},
		{argv: []string{"-g", "src/docs/*", "needle", root + "/src"}, want: nested},
		{argv: []string{"-g", "*.go", "needle", root}, want: vendor},
	} {
		out, err := world.access(false).Search(t.Context(), &RgArgs{Args: slices.Clone(cell.argv)})
		if err != nil || out.ExitCode != 0 || out.Text != cell.want {
			t.Errorf("rg %q printed %+v, %v, wanted %q", cell.argv, out, err, cell.want)
		}
	}
}
