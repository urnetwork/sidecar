//go:build !ios_extension && !sidecar_http

// Which files of a Go app's folder are its source (DESIGN-COMPUTE.md §58.2): the Go files, go.mod and go.sum, and what a
// //go:embed line of a Go file names. The Go app may keep its own data in the same folder, and none of that is source: it
// neither goes into a build nor makes the source another one.

package sidecar

import (
	"path"
	"strconv"
	"strings"
)

// Whether a file is source by its name alone, without a //go:embed that names it.
func goAppSourceName(name string) bool {
	switch path.Base(name) {
	case "go.mod", "go.sum":
		return true
	}
	return strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".s")
}

// A //go:embed pattern, and the folder of the file it stands in.
type goAppEmbed struct {
	folder  string
	pattern string
}

// The patterns of one Go file. It reads lines and no syntax, so it can name one that Go wouldn't, as in a text of several
// lines: that brings a file too many and leaves none out.
func goAppEmbeds(name string, content []byte) []goAppEmbed {
	embeds := []goAppEmbed{}
	if !strings.HasSuffix(name, ".go") {
		return embeds
	}
	for line := range strings.Lines(string(content)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "//go:embed")
		if !ok || rest == "" || rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimSpace(rest) {
			pattern := ""
			if quoted, err := strconv.QuotedPrefix(rest); err == nil {
				pattern, _ = strconv.Unquote(quoted)
				rest = rest[len(quoted):]
			} else {
				pattern = strings.Fields(rest)[0]
				rest = rest[len(pattern):]
			}
			embeds = append(embeds, goAppEmbed{folder: path.Dir(name), pattern: strings.TrimPrefix(pattern, "all:")})
		}
	}
	return embeds
}

// Whether the pattern names the file or a folder that it is in.
func (self goAppEmbed) names(name string) bool {
	if self.folder != "." {
		inFolder, ok := strings.CutPrefix(name, self.folder+"/")
		if !ok {
			return false
		}
		name = inFolder
	}
	for ; name != "."; name = path.Dir(name) {
		if matches, err := path.Match(self.pattern, name); err == nil && matches {
			return true
		}
	}
	return self.pattern == "."
}
