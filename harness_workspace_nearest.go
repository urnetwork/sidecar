//go:build !ios_extension && !sidecar_http

// The nearest existing path of a file call that names one that is not there (DESIGN-COMPUTE §31.5): the error a model
// reads names it, so a misspelled path costs one more call and no search.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
)

// err as the model reads it: where held is not in the workspace, with the existing file nearest to it.
func harnessMissingFile(ctx context.Context, workspace *harnessWorkspace, held string, err error) error {
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return harnessNearestPath(ctx, workspace, held, true, err)
}

// Pi's error of a listing or search whose path is not there, with the existing path nearest to it.
func harnessMissingFolder(ctx context.Context, workspace *harnessWorkspace, name string) error {
	err := fmt.Errorf("Path not found: %s", name)
	held, pathErr := harnessWorkspacePath(name)
	if errors.Is(pathErr, errHarnessNetworkPath) {
		return pathErr
	}
	if pathErr != nil {
		return err
	}
	return harnessNearestPath(ctx, workspace, held, false, err)
}

// err naming the nearest path, a file's alone where files, or err as it is where none is near or the text would pass a
// refusal's bound.
func harnessNearestPath(ctx context.Context, workspace *harnessWorkspace, held string, files bool, err error) error {
	settings := DefaultHarnessSettings()
	if call, ok := HarnessCallFromContext(ctx); ok && call.agent != nil {
		settings = call.agent.harness.settings
	}
	nearest := harnessNearest(ctx, workspace.walkFS(), held, files, settings.NearestPathEntryCount)
	if nearest == "" {
		return err
	}
	named := fmt.Errorf("%w (the nearest existing path is %q)", err, nearest)
	if harnessToolRefusalLimit(settings.ToolRefusalByteCount) < len(named.Error()) {
		return err
	}
	return named
}

// The path of tree closest to held: a misspelling of it, or its own name in another folder. It reads at most count
// entries, the shallowest first. Empty where none is close, since a far guess would send the model to the wrong file.
func harnessNearest(ctx context.Context, tree fs.FS, held string, files bool, count int) string {
	best, bestDistance := "", 0
	limit := max(1, len(held)/4)
	for folders := []string{"."}; len(folders) > 0 && ctx.Err() == nil; folders = folders[1:] {
		entries, err := fs.ReadDir(tree, folders[0])
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if count <= 0 {
				return best
			}
			count--
			if harnessGitPathComponent(entry.Name()) {
				continue
			}
			name := path.Join(folders[0], entry.Name())
			if entry.IsDir() {
				folders = append(folders, name)
				if files {
					continue
				}
			}
			moved := entry.Name() == path.Base(held)
			if !moved && (limit < len(name)-len(held) || limit < len(held)-len(name)) {
				continue
			}
			distance := harnessCommandDistance(held, name)
			if !moved && limit < distance {
				continue
			}
			if best == "" || distance < bestDistance {
				best, bestDistance = name, distance
			}
		}
	}
	return best
}
