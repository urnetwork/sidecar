// ur repo: a person's own git repositories in URnetwork, by name (DESIGN §11.11, "A new repository"; owner decision
// 1176), over the root's git_repositories methods, which the apps' Storage page calls too:
//
//	ur repo create <name> [--git] [--team] [--json] [--network=<net>]    makes one, and says how to clone it or fill it
//	ur repo ls [--json] [--network=<net>]                                each by name, with its address
//
// A repository holds files or git history by what comes into it first. --git says so before that, for the working copies
// that agents then have of it (harness_copies.go).
//
// Typing create is the person's yes, so it asks nothing. The daemon refuses it to an agent's program, whose own ur repo
// create asks the person (harness_tool_repository.go). The same name
// again finishes a repository that was cut short, and never makes a second one. The address and the folder to clone
// into are the daemon's; a teammate chose a team repository's title, so every line goes out through HarnessSanitizeLine.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "repo",
		usage: "  ur repo create <name> [--git] [--team] [--json] [--network=<net>]\n" +
			"  ur repo ls [--json] [--network=<net>]",
		summary: "make a git repository in URnetwork, and list yours; --git says that it is for commits, not for single files; --team shows it to your team, whose members can then ask you for access",
		run:     runUrRepo,
	})
}

func runUrRepo(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, asJson := urOptionString(options, "--network"), urOptionBool(options, "--json")
	reply := &sidecar.DaemonGitRepositoriesReply{}
	if urOptionBool(options, "ls") {
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGitRepositoriesList, &sidecar.DaemonGitRepositoriesParams{Network: network}, false, reply); err != nil {
			return err
		}
		if err := urRepoRefusal(reply); err != nil {
			return err
		}
		if reply.View == nil {
			return errors.New("the daemon answered no list")
		}
		return printUrRepos(cli, reply.View, asJson)
	}
	params := &sidecar.DaemonGitRepositoriesCreateParams{Network: network, Name: urOptionString(options, "<name>"), Git: urOptionBool(options, "--git"), Team: urOptionBool(options, "--team")}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGitRepositoriesCreate, params, true, reply); err != nil {
		return err
	}
	if err := urRepoRefusal(reply); err != nil {
		return err
	}
	if reply.Repository == nil {
		return errors.New("the daemon answered no repository")
	}
	return printUrRepoMade(cli, reply.Repository, asJson)
}

// A refusal as an error, with the address of the repository that stands in the way.
func urRepoRefusal(reply *sidecar.DaemonGitRepositoriesReply) error {
	if reply.Refusal == nil {
		return nil
	}
	message := reply.Refusal.Message
	if repository := reply.Repository; repository != nil && repository.Address != "" {
		message += " Its address: " + repository.Address
	}
	return errors.New(sidecar.HarnessSanitizeLine(message))
}

func printUrRepoJson(cli *urCli, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(data), '\n'))
	return err
}

// The new repository, and the two ways on: a clone of it, or a folder the person has already.
func printUrRepoMade(cli *urCli, repository *sidecar.GitRepositoryView, asJson bool) error {
	if asJson {
		return printUrRepoJson(cli, repository)
	}
	line := func(text string) { cli.printf("%s\n", sidecar.HarnessSanitizeLine(text)) }
	verb := "made "
	if repository.Resumed {
		verb = "finished "
	}
	if repository.Address == "" {
		line(verb + repository.Name + ". This device can't tell its address yet: ur repo ls shows it later")
		return nil
	}
	line(verb + repository.Name + ": " + repository.Address)
	if repository.Team {
		line("your team sees it in its list and can ask you for access")
	}
	line("to start in a new folder:")
	line("  " + urUpdateQuote([]string{"git", "clone", repository.Address, repository.Folder}))
	line("to send a repository you have, in its folder:")
	line("  " + urUpdateQuote([]string{"git", "remote", "add", "origin", repository.Address}))
	line("  git push -u origin HEAD")
	return nil
}

// The repositories, a line each: its name, or its id where it has none, what holds of it, when it was made and its
// address.
func printUrRepos(cli *urCli, view *sidecar.GitRepositoriesView, asJson bool) error {
	if asJson {
		return printUrRepoJson(cli, view)
	}
	if len(view.Repositories) == 0 {
		cli.printf("no repositories yet\n")
	}
	for _, repository := range view.Repositories {
		name := repository.Name
		if name == "" {
			name = "id:" + repository.RepoId.String()
		}
		fields := []string{name}
		if repository.Address != "" {
			fields = append(fields, repository.Address)
		}
		if notes := urRepoNotes(repository); notes != "" {
			fields = append(fields, notes)
		}
		if 0 < repository.MadeMs {
			fields = append(fields, sidecar.ToolMillisText(repository.MadeMs))
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(strings.Join(fields, "  ")))
	}
	if view.CanMake {
		cli.printf("ur repo create <name> makes one\n")
	} else {
		cli.printf("this device can't make one: use one of your own devices\n")
	}
	return nil
}

// What a person needs to know of a repository before they use it.
func urRepoNotes(repository *sidecar.GitRepositoryView) string {
	if repository.Unfinished {
		if repository.Device != "" {
			return "being made on " + repository.Device
		}
		return "not finished: " + urUpdateQuote([]string{"ur", "repo", "create", repository.Name}) + " finishes it"
	}
	notes := []string{}
	switch repository.Access {
	case "":
		notes = append(notes, "this device can't open it")
	case "read":
		notes = append(notes, "read only")
	}
	if repository.Team {
		notes = append(notes, "shown to your team")
	}
	return strings.Join(notes, ", ")
}
