// ur ls and ur cat: the two commands that anybody who knows a shell types first, for the network's files by their ur://
// address or by the folder that ur bash has them in (DESIGN-COMPUTE §60.7a, §61). They are ur bash's own ls and cat, so
// options, output and what an agent may read are the same there.
//
//	ur ls                                   the network's repositories
//	ur ls -l ur://<network>/<repo>/docs     a folder of one
//	ur cat /evs/<name>/README.md
//
// A file of this computer is its own shell's, and is refused with that said.

package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

func init() {
	for name, summary := range map[string]string{
		"ls":  "list the network's repositories, or a folder of one",
		"cat": "print a file of a repository in the network",
	} {
		registerUrCommand(&urCommand{name: name, usage: fmt.Sprintf("  ur %s [<option>...] [<ur-url-or-/evs-path>...]", name), summary: summary, raw: runUrBashCommand(name)})
	}
}

const urUrlScheme = "ur://"

// The folder of ur bash that a word of the command names, and its network by the address, "" for none. ok is false for a
// word that names no file of the network.
func urEvsPath(word string) (name string, network string, ok bool) {
	address, isUrl := strings.CutPrefix(word, urUrlScheme)
	if !isUrl {
		return word, "", word == "/evs" || strings.HasPrefix(word, "/evs/")
	}
	network, inner, _ := strings.Cut(address, "/")
	if inner = strings.TrimSuffix(inner, "/"); inner == "" {
		return "/evs", network, network != ""
	}
	repo, rest, _ := strings.Cut(inner, "/")
	if repoId, err := sidecar.ParseToolId(repo); err == nil {
		repo = "id:" + repoId.String()
	}
	return strings.TrimSuffix("/evs/"+repo+"/"+rest, "/"), network, true
}

// Runs one command of ur bash with the words that ur got.
func runUrBashCommand(name string) func(ctx context.Context, cli *urCli, args []string) int {
	return func(ctx context.Context, cli *urCli, args []string) int {
		parsed := &urBashArgs{name: name, isText: true, hasScript: true, script: name + ` "$@"`}
		named := false
		for i, word := range args {
			if network, ok := strings.CutPrefix(word, "--network="); ok {
				parsed.network = network
				continue
			}
			if strings.HasPrefix(word, "-") && word != "-" && !slices.Contains(args[:i], "--") {
				parsed.words = append(parsed.words, word)
				continue
			}
			inner, network, ok := urEvsPath(word)
			if !ok {
				fmt.Fprintf(cli.stderr, "ur %s: %s: ur %s reads the network's files, by ur:// or /evs/<name>; for a file on this computer use %s itself\n", name, urSearchSafe(word), name, name)
				return urExitUsage
			}
			if network != "" {
				if parsed.network != "" && parsed.network != network {
					fmt.Fprintf(cli.stderr, "ur %s: one network at a time\n", name)
					return urExitUsage
				}
				parsed.network = network
			}
			parsed.words, named = append(parsed.words, inner), true
		}
		if !named {
			if name != "ls" {
				fmt.Fprintf(cli.stderr, "ur %s: which file? ur ls lists the repositories\n", name)
				return urExitUsage
			}
			parsed.words = append(parsed.words, "/evs")
		}
		return runUrBashHere(ctx, cli, parsed)
	}
}

// Commands that models guess, each with the one that does it. A guess is answered with the name and not run, since what
// they meant by its options is a guess too.
var urGuessedCommands = map[string]string{
	"runs": "ur harness runs", "agents list": "ur agents ls", "repos": "ur repo ls", "repo list": "ur repo ls",
	"tls publish": "ur bridge public-tls", "publish": "ur bridge public-tls", "skills": "ur skillhub", "skill": "ur skillhub",
	"evs list": "ur ls", "evs history": "ur evs log", "evs cat": "ur cat", "evs read": "ur cat", "networks": "ur status",
	"search-web": "ur web-search", "websearch": "ur web-search", "logs": "ur harness runs",
}

// Options of Unix find, which ur find doesn't have.
var urUnixFindOptions = []string{"-name", "-iname", "-path", "-type", "-maxdepth", "-mindepth", "-exec", "-mtime", "-newer", "-size", "-print", "-delete"}

// What to say of a command that somebody guessed, "" for one that is ur's own.
func urGuessedCommand(words []string) string {
	if len(words) == 0 {
		return ""
	}
	if words[0] == "find" {
		at := slices.IndexFunc(words, func(word string) bool { return slices.Contains(urUnixFindOptions, word) })
		if at < 0 {
			return ""
		}
		pattern := "*.go"
		if (words[at] == "-name" || words[at] == "-iname") && at+1 < len(words) {
			pattern = words[at+1]
		}
		return fmt.Sprintf("ur find takes a glob or words, here: ur find --pattern=%s\nUnix find with its own options over the network's files: ur bash \"find /evs -name %s\"", urShellWord(pattern), urShellWord(pattern))
	}
	guess := words[0]
	if 1 < len(words) {
		if urGuessedCommands[guess+" "+words[1]] != "" {
			guess += " " + words[1]
		}
	}
	right := urGuessedCommands[guess]
	if right == "" || urCommands[guess] != nil {
		return ""
	}
	return fmt.Sprintf("ur has no %s: it is %s", guess, right)
}

// A word as a shell takes it back.
func urShellWord(word string) string {
	return "'" + strings.ReplaceAll(sidecar.HarnessSanitizeLine(word), "'", `'\''`) + "'"
}
