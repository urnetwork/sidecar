//go:build !ios_extension && !sidecar_http

// The nearest existing path of a file call that names one that is not there (DESIGN-COMPUTE §31.5): the error a model
// reads names it, so a misspelled path costs one more call and no search. A name that is one of the network's, a repository
// or a file that find gave, is named by its path under /evs. Nothing is opened by such a guess.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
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
	err := fmt.Errorf("Path not found: %s", harnessShownName(name))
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
	limit := harnessToolRefusalLimit(settings.ToolRefusalByteCount)
	if names := harnessNetworkNearest(ctx, workspace, held); len(names) != 0 {
		if named := fmt.Errorf("%w (in your person's network: %s)", err, harnessPlainNames(names)); len(named.Error()) <= limit {
			err = named
		}
	}
	nearest := harnessNearest(ctx, workspace.walkFS(), held, files, settings.NearestPathEntryCount)
	if nearest == "" {
		return err
	}
	named := fmt.Errorf("%w (the nearest existing path is %q)", err, nearest)
	if limit < len(named.Error()) {
		return err
	}
	return named
}

// The most paths of the network that a missing path is answered with.
const harnessNetworkNearestCount = 3

// The paths under /evs that held may have meant: of the repository it begins with the name of, and of the files of that
// name that the session's tools have shown. Only what the agent's own tools reach.
func harnessNetworkNearest(ctx context.Context, workspace *harnessWorkspace, held string) []string {
	tool, _, network, err := harnessPlaceTool(ctx, HarnessToolEvsList)
	if err != nil || held == "." {
		return nil
	}
	first, rest, _ := strings.Cut(held, "/")
	names := harnessCalledPaths(tool.places(ctx, network), first, rest)
	for _, name := range workspace.names.remoteNamed(held) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names[:min(len(names), harnessNetworkNearestCount)]
}

// rest in each repository that is called name and that the caller reads.
func harnessCalledPaths(places *EvsPlaces, name string, rest string) []string {
	paths := []string{}
	called, err := places.called()
	if err != nil {
		return paths
	}
	for _, repoId := range evsCalledIds(called, name) {
		if _, readable := places.kinds()[repoId]; readable {
			paths = append(paths, places.Path(repoId, rest))
		}
	}
	slices.Sort(paths)
	return paths
}

// What a write's answer adds where held begins a folder of the workspace that is called as a repository is, "" where it
// doesn't: the model may have meant the repository, and its person finds none of the workspace's files.
func harnessNewFolderNote(ctx context.Context, workspace *harnessWorkspace, held string) string {
	folder, _, inFolder := strings.Cut(held, "/")
	if !inFolder {
		return ""
	}
	if _, _, err := workspace.Stat(folder); !errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	tool, _, network, err := harnessPlaceTool(ctx, HarnessToolEvsList)
	if err != nil {
		return ""
	}
	paths := harnessCalledPaths(tool.places(ctx, network), folder, "")
	if len(paths) == 0 {
		return ""
	}
	return ". " + folder + " is a new folder of your workspace, and not your person's " + strings.Join(paths[:min(len(paths), harnessNetworkNearestCount)], " or ")
}

// The paths of the network that the session's tools have shown and that end with name.
func (self *workspaceNames) remoteNamed(name string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for remote := range self.remotes {
		if strings.HasSuffix(remote, "/"+name) {
			names = append(names, remote)
		}
	}
	return names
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
