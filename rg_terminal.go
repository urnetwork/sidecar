//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Terminal-local searches run in the caller process. A daemon must never
// open the terminal's paths on a caller's behalf.
package sidecar

import (
	"context"
	"os"
	"strings"
)

// How wide ur's help is.
const rgTerminalHelpColumns = 80

// Search under the terminal's current directory. A nil result without
// an error asks the terminal to forward the argv to the selected daemon.
// A sparse clone of ur git's asks the daemon for the files it left
// unfetched, and for nothing else (rg_sparse.go).
func RgLocal(ctx context.Context, in *RgArgs, ask RgSparseAsk) (*RgResult, error) {
	if in == nil {
		return nil, ErrSearchRequest
	}
	for _, name := range RgPaths(in) {
		if isEvsPlaceText(name) {
			return nil, nil
		}
	}
	if _, display, err := rgParseOperandArgs(in.Args, defaultRgArgsSettings(), true); !in.Grep && err == nil &&
		(display == rgArgsDisplayShortHelp || display == rgArgsDisplayLongHelp) {
		return &RgResult{Text: rgTerminalHelp()}, nil
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	settings := DefaultHarnessSettings()
	workspace := &harnessWorkspace{root: root, capByteCount: settings.WorkspaceDesktopByteCount}
	tool := &harnessRgTool{local: workspace, host: &rgSparseTerminalHost{dir: dir, ask: ask}, settings: settings, search: defaultHarnessRgSettings(), apart: true, near: in.Near}
	return tool.searchArgs(ctx, in)
}

// ripgrep's own words for the options that a search of a folder takes, and the names of those that one over the network's
// files takes besides.
func rgTerminalHelp() string {
	_, options, _ := strings.Cut(rgArgsShortHelp, "INPUT OPTIONS:\n")
	options, _, _ = strings.Cut(options, "UR OPTIONS:\n")
	text := &strings.Builder{}
	text.WriteString("INPUT OPTIONS:\n" + options + "UR OPTIONS:\n" +
		"  --ur-max-read=SIZE              Read at most SIZE of your network, as 2G.\n" +
		"  --ur-untrusted=include          Also show matches in files from outside.\n\n" +
		"ALSO, WHERE EVERY PATH IS ur://:\n")
	line := " "
	for _, flag := range rgEvsFlagList() {
		name := flag.long
		if flag.short != "" {
			name = flag.short + ", " + name
		}
		if rgTerminalHelpColumns < len(line)+len("  ")+len(name) {
			text.WriteString(line + "\n")
			line = " "
		}
		line += " " + name + " "
	}
	text.WriteString(line + "\n")
	return text.String()
}

// The paths an argv names, by the front end it is for. None for an argv
// that doesn't parse, whose error the search itself reports.
func RgPaths(in *RgArgs) []string {
	if in.Grep {
		if args, err := rgParseGnuArgs(in.Args, defaultRgArgsSettings()); err == nil && args != nil {
			return args.Paths
		}
		return nil
	}
	if args, _, err := rgParseOperandArgs(in.Args, defaultRgArgsSettings(), true); err == nil && args != nil {
		return args.Paths
	}
	return nil
}

// Why the search's own reading takes none of the argv, nil where it does. Nothing is searched.
func CheckRgArgs(in *RgArgs) error {
	if in.Grep {
		_, err := rgParseGnuArgs(in.Args, defaultRgArgsSettings())
		return err
	}
	_, _, err := rgParseOperandArgs(in.Args, defaultRgArgsSettings(), true)
	return err
}
