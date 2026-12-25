// The packages of a build as Go's own go/build reads them, over any fs.FS: the person's folder in EVS, a folder of the
// disk, or a downloaded module, which is read from its zip and never unpacked. Only files that wasip1/wasm builds are
// chosen, and nothing in them runs: no cgo, no `go generate`, no assembly (§58.3).

package goapp

import (
	"bytes"
	"errors"
	"fmt"
	"go/build"
	"go/token"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// A module whose files the build may read.
type sourceModule struct {
	// its import path
	path string
	// empty for the person's own module
	version string
	// the Go version its go.mod names, or empty
	goVersion string
	files     fs.FS
}

// The name a file of the module has in a stack trace and in the compiler's messages, as Go's -trimpath gives it.
func (self *sourceModule) recordedPath(file string) string {
	if self.version == "" {
		return self.path + "/" + file
	}
	return self.path + "@" + self.version + "/" + file
}

// One package of source, read.
type sourcePackage struct {
	importPath string
	module     *sourceModule
	// its folder in the module, "." for the top
	directory string
	// the package clause
	name string
	// file names in the folder, in order
	goFiles []string
	imports []string
	// where the first file that imports it does
	importPositions map[string]token.Position
	// //go:embed patterns, and the files each stands for by their path in the folder
	embedPatternFiles map[string][]string
	// //go:debug lines, without the prefix
	debugDirectives []string
	// false when a file declares a function that Go code can't hold the body of
	isComplete bool
	// of main: it is compiled with one more file, which imports the bridge
	linksBridge bool
}

// go/build's view of one module.
func buildContext(module *sourceModule, toolchain *Toolchain, settings *BuildSettings) *build.Context {
	releaseTags := []string{}
	for minor := range toolchain.goMinor {
		releaseTags = append(releaseTags, fmt.Sprintf("go1.%d", minor+1))
	}
	return &build.Context{
		GOARCH:      "wasm",
		GOOS:        "wasip1",
		Compiler:    "gc",
		ToolTags:    toolchain.Manifest.ToolTags,
		ReleaseTags: releaseTags,
		JoinPath:    path.Join,
		IsAbsPath:   path.IsAbs,
		IsDir: func(name string) bool {
			info, err := fs.Stat(module.files, name)
			return err == nil && info.IsDir()
		},
		HasSubdir: func(root string, directory string) (string, bool) { return "", false },
		ReadDir: func(name string) ([]fs.FileInfo, error) {
			entries, err := fs.ReadDir(module.files, name)
			if err != nil {
				return nil, err
			}
			infos := []fs.FileInfo{}
			for _, entry := range entries {
				info, err := entry.Info()
				if err != nil {
					return nil, err
				}
				infos = append(infos, info)
			}
			return infos, nil
		},
		OpenFile: func(name string) (io.ReadCloser, error) {
			content, err := readSourceFile(module.files, name, settings)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(bytes.NewReader(content)), nil
		},
	}
}

func readSourceFile(files fs.FS, name string, settings *BuildSettings) ([]byte, error) {
	file, err := files.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, settings.SourceFileMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if settings.SourceFileMaxByteCount < int64(len(content)) {
		return nil, fmt.Errorf("%s is over %d bytes", name, settings.SourceFileMaxByteCount)
	}
	return content, nil
}

// Reads the package in one folder of the module. A fault in the source is a *SourceError whose files are named as the
// person sees them.
func readSourcePackage(module *sourceModule, directory string, importPath string, toolchain *Toolchain, settings *BuildSettings) (*sourcePackage, error) {
	inModule := func(err error) error {
		sourceErr := (*SourceError)(nil)
		if module.version != "" && errors.As(err, &sourceErr) {
			for _, diagnostic := range sourceErr.Diagnostics {
				if diagnostic.File != "" {
					diagnostic.File = module.recordedPath(diagnostic.File)
				}
				diagnostic.InModule = true
			}
		}
		return err
	}
	read, err := buildContext(module, toolchain, settings).ImportDir(directory, 0)
	if err != nil {
		if sourceErr, ok := sourceErrorOfParse(err); ok {
			return nil, inModule(sourceErr)
		}
		noGoErr := (*build.NoGoError)(nil)
		if errors.As(err, &noGoErr) {
			reason := "no Go files"
			if read != nil && 0 < len(read.IgnoredGoFiles) {
				reason = "no Go file for a Go app: each is for another system, or uses cgo"
			}
			return nil, inModule(sourceErrorf("", "%s: %s", importPath, reason))
		}
		return nil, inModule(sourceErrorf("", "%s: %v", importPath, err))
	}
	sourcePackage := &sourcePackage{
		importPath: importPath, module: module, directory: directory, name: read.Name, goFiles: read.GoFiles, imports: read.Imports,
		importPositions: map[string]token.Position{}, embedPatternFiles: map[string][]string{}, isComplete: true,
	}
	for imported, positions := range read.ImportPos {
		sourcePackage.importPositions[imported] = positions[0]
	}
	for _, directive := range read.Directives {
		if text, ok := strings.CutPrefix(directive.Text, "//go:debug "); ok {
			sourcePackage.debugDirectives = append(sourcePackage.debugDirectives, strings.TrimSpace(text))
		}
	}
	// a file of assembly for wasm would need Go's assembler. An empty one is how a package says that a function's body
	// is elsewhere
	for _, name := range read.SFiles {
		content, err := readSourceFile(module.files, path.Join(directory, name), settings)
		if err != nil {
			return nil, err
		}
		if !isEmptyAssembly(content) {
			return nil, inModule(sourceErrorf(path.Join(directory, name), "a Go app can't have assembly"))
		}
		sourcePackage.isComplete = false
	}
	if 0 < len(read.SysoFiles) {
		return nil, inModule(sourceErrorf(path.Join(directory, read.SysoFiles[0]), "a Go app can't have object files"))
	}
	for _, pattern := range read.EmbedPatterns {
		files, err := embeddedFiles(module.files, directory, pattern)
		if err != nil {
			position := read.EmbedPatternPos[pattern][0]
			return nil, inModule(sourceErrorAt(position, "pattern %s: %v", pattern, err))
		}
		sourcePackage.embedPatternFiles[pattern] = files
	}
	return sourcePackage, nil
}

// True for assembly that holds comments, blank lines and preprocessor lines alone.
func isEmptyAssembly(content []byte) bool {
	text := string(content)
	for {
		before, rest, ok := strings.Cut(text, "/*")
		if !ok {
			break
		}
		_, after, ok := strings.Cut(rest, "*/")
		if !ok {
			return false
		}
		text = before + after
	}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "//") && !strings.HasPrefix(line, "#") {
			return false
		}
	}
	return true
}

// The files one //go:embed pattern stands for, by the go command's rules (cmd/go/internal/load, resolveEmbed): a folder
// brings its files but those whose names begin with . or _, unless the pattern starts with all:, and nothing comes from
// another module's folder or through a link.
func embeddedFiles(files fs.FS, directory string, pattern string) ([]string, error) {
	glob, all := strings.CutPrefix(pattern, "all:")
	if _, err := path.Match(glob, ""); err != nil || !fs.ValidPath(glob) {
		return nil, errors.New("invalid pattern syntax")
	}
	inDirectory := files
	if directory != "." {
		var err error
		if inDirectory, err = fs.Sub(files, directory); err != nil {
			return nil, err
		}
	}
	matches, err := fs.Glob(inDirectory, glob)
	if err != nil {
		return nil, err
	}
	isOtherModule := func(name string) bool {
		for ; name != "."; name = path.Dir(name) {
			if _, err := fs.Stat(inDirectory, path.Join(name, "go.mod")); err == nil {
				return true
			}
		}
		return false
	}
	embedded := []string{}
	for _, match := range matches {
		info, err := fs.Stat(inDirectory, match)
		if err != nil {
			return nil, err
		}
		switch {
		case info.Mode().IsRegular():
			if isOtherModule(path.Dir(match)) {
				return nil, fmt.Errorf("cannot embed file %s: in different module", match)
			}
			embedded = append(embedded, match)
		case info.IsDir():
			if isOtherModule(match) {
				return nil, fmt.Errorf("cannot embed directory %s: in different module", match)
			}
			count := 0
			err := fs.WalkDir(inDirectory, match, func(name string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				base := path.Base(name)
				if name != match && !all && (base[0] == '.' || base[0] == '_') {
					if entry.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if entry.IsDir() {
					if _, err := fs.Stat(inDirectory, path.Join(name, "go.mod")); err == nil {
						return fs.SkipDir
					}
					return nil
				}
				if entry.Type().IsRegular() {
					count += 1
					embedded = append(embedded, name)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			if count == 0 {
				return nil, fmt.Errorf("cannot embed directory %s: contains no embeddable files", match)
			}
		default:
			return nil, fmt.Errorf("cannot embed irregular file %s", match)
		}
	}
	if len(embedded) == 0 {
		return nil, errors.New("no matching files found")
	}
	slices.Sort(embedded)
	return slices.Compact(embedded), nil
}
