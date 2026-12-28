//go:build !sidecar_http && !ios_extension

// The git repositories of a takeout: Repositories/<name>.bundle, git's own file of a repository, with every shared branch
// and tag that stands and its history (evs_export_bundle.go), and beside it Repositories/<name>.lfs with what git LFS keeps
// apart, laid out as a clone's .git/lfs is. A version whose content was erased is its stub in both.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
)

// The git repositories' part of a takeout, with the size of each.
type takeoutGitSection struct {
	sidecar *Sidecar
	// about how large each repository is, by its id and its refs' heads: the store tells it from the whole history
	byteCounts map[string]int64
}

// Says that this section is the repositories.
func (self *takeoutGitSection) partKind() TakeoutPartKind {
	return TakeoutPartRepositories
}

// Visits each repository's bundle and its large files, and marks what couldn't be read.
func (self *takeoutGitSection) walk(ctx context.Context, walk takeoutWalk) error {
	// whose they are is said once, by the files
	list, err := self.sidecar.takeoutRepos(ctx)
	if err != nil {
		return err
	}
	for _, repoId := range list.unsure {
		walk.unknown((&takeoutRepo{repoId: repoId}).key(TakeoutPartRepositories))
	}
	names := newTakeoutNames()
	begun := false
	for _, repo := range list.repos {
		standing, ok, err := repo.refs(ctx, takeoutQuietWalk{takeoutWalk: walk}, TakeoutPartRepositories)
		if err != nil {
			return err
		}
		if !ok || !standing.isGit() {
			continue
		}
		if !begun {
			begun = true
			if err := walk.visit(takeoutPartReadme(TakeoutPartRepositories)); err != nil {
				return err
			}
		}
		repo.leaveRefs(walk, standing)
		base := takeoutPartFolder(TakeoutPartRepositories) + "/" + strings.ReplaceAll(repo.title, "/", "_")
		heads := sha256.New()
		for _, ref := range standing.Refs {
			fmt.Fprintf(heads, "%x %d %x\n", ref.Name, ref.Head.GetVersion(), ref.Head.GetChain())
		}
		refNames := standing.names()
		stamp := fmt.Sprintf("%x", heads.Sum(nil)[:16])
		item := &takeoutItem{
			key: repo.key(TakeoutPartRepositories) + "0", name: names.path(base + ".bundle"), packed: true,
			stamp: stamp, erased: standing.erased(), byteCount: self.byteCount(ctx, repo, stamp),
			write: func(ctx context.Context, out io.Writer) error {
				result, err := repo.repo.ExportBundle(ctx, &EvsExportBundleArgs{RefNames: refNames}, out)
				if err == nil && result.ObjectCount == 0 {
					// nothing was pushed yet, and git has no bundle of nothing
					return errTakeoutGone
				}
				return err
			},
		}
		if item.name != base+".bundle" {
			item.original = base + ".bundle"
		}
		if err := walk.visit(item); err != nil {
			return err
		}
		if standing.Lfs != nil {
			files := &takeoutRefFiles{
				repo: repo.repo, refName: EvsLfsRefName, erased: standing.erased(), walk: takeoutLfsWalk{takeoutWalk: walk}, names: names,
				folder: base + ".lfs/objects", key: repo.key(TakeoutPartRepositories) + "1/",
			}
			if err := files.directory(ctx, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// About what the bundle will have, 0 where it can't be said: what the store has of the main branch.
func (self *takeoutGitSection) byteCount(ctx context.Context, repo *takeoutRepo, stamp string) int64 {
	key := fmt.Sprintf("%x/%s", repo.repoId[:], stamp)
	if byteCount, ok := self.byteCounts[key]; ok {
		return byteCount
	}
	status, err := repo.repo.StorageStatus(ctx, nil)
	if err != nil {
		return 0
	}
	byteCount := status.VersionlessByteCount + status.UnnamedByteCount
	for _, path := range status.Paths {
		byteCount += path.ByteCount
	}
	self.byteCounts[key] = int64(byteCount)
	return int64(byteCount)
}

// The walk of one section, for what another section says already.
type takeoutQuietWalk struct {
	takeoutWalk
}

// Counts a part that is missing only as unknown, so that nothing of it is taken out of the copy.
func (self takeoutQuietWalk) missing(below string, name string, count int64, err error) {
	self.takeoutWalk.unknown(below)
}

// The large files' walk: the store's own settings beside them aren't the person's.
type takeoutLfsWalk struct {
	takeoutWalk
}

// Passes on only the large files of a git LFS folder, which are named by their hashes.
func (self takeoutLfsWalk) visit(item *takeoutItem) error {
	parts := strings.Split(item.name, "/")
	if len(parts[len(parts)-1]) != 2*sha256.Size {
		return nil
	}
	return self.takeoutWalk.visit(item)
}
