//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A takeout's git bundle into a repo that was made for it (storage_back_bring.go), by the import that ur evs import runs:
// the oids stay, and a run after a kill goes on from the import's own record. The bundle is unpacked into a repository in
// the scratch directory, named by the repo it goes to so that each run finds the last one's, and deleted at the end.
// git's hooks and settings aren't in a bundle, and none of the person's are read. Nothing wires it yet
// (storage_migrate_merge_git.go's header): a bundle stays in the takeout, and its line on the page says so (owner decision
// 1744).

package sidecar

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const storageBackGitDirectory = "storage-back"

// Sets how a takeout's git bundle is brought into a repo.
func init() {
	storageBackBundle = bringStorageBackBundle
}

// Brings the bundle of takeout named so into args.Destination.
func bringStorageBackBundle(ctx context.Context, takeout *storageBackTakeout, args *StorageMergeArgs, bundle string) error {
	if err := storageMergeGitPreflight(args); err != nil {
		return err
	}
	directory := filepath.Join(args.ScratchDir, storageBackGitDirectory, args.Destination.RepoId().String())
	if err := os.RemoveAll(directory); err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	home, repository := filepath.Join(directory, "home"), filepath.Join(directory, "repository")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	bundleFile := filepath.Join(directory, "takeout.bundle")
	if err := storageBackWriteFile(ctx, takeout.files, bundle, bundleFile); err != nil {
		return err
	}
	runner, err := NewEvsGitRunner(ctx, args.GitPath, home, args.Destination.Client().settings, nil)
	if err != nil {
		return err
	}
	if _, err := runner.Run(ctx, "", "init", "--quiet", "--bare", "--object-format=sha1", "--template=", repository); err != nil {
		return err
	}
	if _, err := runner.RunWith(ctx, &EvsGitRunArgs{
		Dir: repository, SilentTimeout: runner.settings.GitFetchSilentMaxTimeout,
		Args: []string{"fetch", "--no-tags", "--progress", bundleFile, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"},
	}); err != nil {
		return err
	}
	// git-lfs keeps a bare repository's files here
	for file, name := range takeout.lfsObjects(bundle) {
		if err := storageBackWriteFile(ctx, takeout.files, name, filepath.Join(repository, filepath.FromSlash(file))); err != nil {
			return err
		}
	}
	out, err := runner.Run(ctx, repository, "for-each-ref", "--format=%(refname)", "refs/heads", "refs/tags")
	if err != nil {
		return err
	}
	held, err := storageBackRefs(ctx, args.Destination)
	if err != nil {
		return err
	}
	records, err := evsImportRecords(args.Destination.Client().args.Store, args.Destination.RepoId())
	if err != nil {
		return err
	}
	for _, ref := range strings.Fields(string(out)) {
		target, err := EvsGitRefName(ref)
		if err != nil {
			// no repo here has such a ref, so a takeout has none
			continue
		}
		isHeld := slices.ContainsFunc(held, func(heldRef *storageBackRef) bool { return string(heldRef.name) == string(target) })
		isCut := slices.ContainsFunc(records, func(record *EvsImportRecord) bool { return string(record.Target) == string(target) })
		if isHeld && !isCut {
			// it came whole before, and what people did with it since stands
			continue
		}
		if _, err := args.Destination.Import(ctx, &EvsImportArgs{Dir: repository, Ref: ref, Target: target}); err != nil {
			return err
		}
		testHookBarrier("storage_back.ref", ref)
	}
	return nil
}

// Writes the takeout's file name to file, which is new.
func storageBackWriteFile(ctx context.Context, files StorageFolder, name string, file string) error {
	content, _, err := files.OpenFile(name)
	if err != nil {
		return err
	}
	defer content.Close()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	writer, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(writer, &storageBackReader{ctx: ctx, reader: content}); err != nil {
		writer.Close()
		return err
	}
	return writer.Close()
}
