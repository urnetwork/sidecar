//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// rg over a run's working copies (harness_copies.go), where rg reads repositories at all.

package sidecar

import (
	"context"
	"io/fs"
)

// See rgNamesSource.
func (self *harnessCopyRepo) RgFileNames(ctx context.Context, ref []byte, git bool, visit func(string, string, uint64, bool, bool)) (Id, uint64, string, error) {
	if len(ref) != 0 {
		source, ok := self.harnessEvsRepo.(rgNamesSource)
		if !ok {
			return Id{}, 0, "", errHarnessEvsUnavailable
		}
		return source.RgFileNames(ctx, ref, git, visit)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return Id{}, 0, "", err
	}
	defer copied.Close()
	return Id{}, 0, "", copied.walk(ctx, "", func(name string, info fs.FileInfo) error {
		visit(name, harnessCopyKind(info), 0, copied.untrusted, false)
		return nil
	})
}

// See rgVersionsSource.
func (self *harnessCopyRepo) RgFileVersions(ctx context.Context, ref []byte, refId Id, head uint64, names []string) (map[string]*RgFileVersion, error) {
	if len(ref) != 0 {
		source, ok := self.harnessEvsRepo.(rgVersionsSource)
		if !ok {
			return nil, errHarnessEvsUnavailable
		}
		return source.RgFileVersions(ctx, ref, refId, head, names)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	defer copied.Close()
	versions := map[string]*RgFileVersion{}
	for _, name := range names {
		if info, err := copied.Lstat(name); err == nil && !info.IsDir() {
			versions[name] = &RgFileVersion{ByteCount: info.Size(), Link: info.Mode()&fs.ModeSymlink != 0, TimeMs: info.ModTime().UnixMilli()}
		}
	}
	return versions, nil
}

// See rgVersionsSource. A copy's file has the time of its last change alone.
func (self *harnessCopyRepo) RgCreatedTimeMs(ctx context.Context, ref []byte, name string) (int64, error) {
	if len(ref) != 0 {
		if source, ok := self.harnessEvsRepo.(rgVersionsSource); ok {
			return source.RgCreatedTimeMs(ctx, ref, name)
		}
		return 0, errHarnessEvsUnavailable
	}
	versions, err := self.RgFileVersions(ctx, ref, Id{}, 0, []string{name})
	if err != nil || versions[name] == nil {
		return 0, err
	}
	return versions[name].TimeMs, nil
}
