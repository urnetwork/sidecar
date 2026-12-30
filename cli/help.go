// What ur says of itself: ur -h, the help of each command and of each one below it, and what a wrong use answers. The
// texts are package urhelp's, one file for each command, and the usage lines are those the commands register, so that the
// two can't differ (help_texts_test.go).
//
//	asking    -h, --help, -? or --? before a lone --, ur help <command> [<subcommand>], and ur <command> help where no
//	          argument could be meant. A command that hands its words on is asked with its first word, and ur git and ur jj
//	          with any that git's own reading leaves
//	answer    standard output and status 0, with no daemon, network or sign-in. ur by itself answers as ur -h does
//	wrong     standard error and status 2: what is wrong in one line, the usage of the nearest command, and how to ask
//	agents    the same texts, through ur itself and through the ur tool (HarnessSettings.CommandText)

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/urhelp"
)

// Among the first lines of ur -h where nobody has signed in here.
const urHelpSignIn = "You aren't signed in on this computer yet: ur login does that."

var (
	urHelpValue  = regexp.MustCompile(`(--[a-z-]+) (<[^>]+>)`)
	urHelpChoice = regexp.MustCompile(`<[^<>]*\|[^<>]*>`)
	// Arguments that the word help can't be: ids, numbers, addresses, and names from a list of ours.
	urHelpNoWord = regexp.MustCompile(`^<(?:(?:[a-z]+[_-])*id|usd|count|n|seats|port|ip|email|url|harness|provider|program)>$`)
)

// Every command of ur, by its first word: those registered, and the ones that agents have in a run, which a terminal
// takes too.
func urHelpCommands() map[string]*urhelp.Command {
	commands := map[string]*urhelp.Command{}
	usages := urAgentUsages()
	for name := range urCommands {
		commands[name] = urHelpCommandOf(name, usages[name])
	}
	for name, usage := range usages {
		commands[name] = urHelpCommandOf(name, usage)
	}
	return commands
}

// The command of this first word, nil where ur has none.
func urHelpCommand(name string) *urhelp.Command {
	usage := urAgentUsages()[name]
	if urCommands[name] == nil && usage == "" {
		return nil
	}
	return urHelpCommandOf(name, usage)
}

func urHelpCommandOf(name string, agentUsage string) *urhelp.Command {
	registered := urCommands[name]
	if registered == nil {
		return urhelp.NewCommand(name, agentUsage, "")
	}
	command := urhelp.NewCommand(name, urHelpUsage(registered), registered.summary)
	command.AddUsage(agentUsage)
	return command
}

// The usage lines of a command as a person reads them.
func urHelpUsage(command *urCommand) string {
	switch command.name {
	case "models":
		// docopt has no option that takes a value in one line and none in another
		return urModelsUsage
	case "git", "jj":
		lines := []string{command.usage}
		for _, form := range sidecar.GitCommandForms(command.name == "jj") {
			form, _, _ = strings.Cut(form, " (outside hosts)")
			lines = append(lines, "  ur "+command.name+" "+form)
		}
		return strings.Join(lines, "\n")
	}
	return command.usage
}

// The usage lines of the commands that agents have in a run, by their first word, without those a command registers for
// people.
func urAgentUsages() map[string]string {
	usages := map[string]string{}
	for _, line := range sidecar.HarnessCommandLines() {
		words := strings.Fields(line)
		if registered := urCommands[words[1]]; registered != nil && strings.Contains(registered.usage+"\n", "  "+strings.Join(words[:3], " ")+" ") &&
			// a file by its address, beside a whole repository by its id
			words[1]+" "+words[2] != "evs delete" {
			continue
		}
		usages[words[1]] += "  " + urAgentLine(line) + "\n"
	}
	return usages
}

// An agent's usage line as ur's own are written: a value after =, and a choice of values without |.
func urAgentLine(line string) string {
	line = urHelpValue.ReplaceAllString(line, "$1=$2")
	return urHelpChoice.ReplaceAllStringFunc(line, func(choice string) string { return strings.ReplaceAll(choice, "|", "_or_") })
}

// The words of the command whose help args, those past ur, ask for: none for ur's own. ok is false where they ask for
// none.
func (self *urCli) helpAsked(args []string) (command []string, ok bool) {
	if len(args) == 0 {
		return nil, false
	}
	if args[0] == "help" || urhelp.Asked(args[:1]) {
		words := urPlainWords(args)
		for 0 < len(words) && words[0] == "help" {
			words = words[1:]
		}
		return words, true
	}
	registered, name := urCommands[args[0]], args[0]
	if registered != nil && registered.raw != nil {
		return urRawHelpAsked(name, args[1:])
	}
	if urhelp.Asked(args) {
		return urHelpPath(args), true
	}
	return urHelpWord(args)
}

// The words of the command that args are for, and the word after them where it is none of its commands.
func urHelpPath(args []string) []string {
	root := urHelpCommand(args[0])
	if root == nil {
		return args[:1]
	}
	command, rest := root.Match(args)
	if 0 < len(rest) && 0 < len(command.Commands) && !command.Takes(rest[0]) {
		return append(slices.Clone(command.Path), rest[0])
	}
	return command.Path
}

// ur mail help, and ur mail help list, where help could be no argument.
func urHelpWord(args []string) (command []string, ok bool) {
	at := slices.Index(args, "help")
	if at < 1 {
		return nil, false
	}
	root := urHelpCommand(args[0])
	if root == nil || slices.ContainsFunc(args, func(word string) bool { return strings.HasPrefix(word, "-") }) {
		return nil, false
	}
	// ur harness takes any prompt, but not the one word help, nor that with one of its commands
	isHarnessHelp := args[0] == "harness" && at == 1 && (len(args) == 2 || len(args) == 3 && urHarnessSubcommands[args[2]] != nil)
	before, rest := root.Match(args[:at])
	if 0 < len(rest) {
		return nil, false
	}
	without := slices.Delete(slices.Clone(args), at, at+1)
	if urHelpIsArgument(before) && !isHarnessHelp {
		// as in ur run help, which lacks what a run has to have
		if _, rest := root.Match(without); 0 < len(rest) || urParses(args) == nil {
			return nil, false
		}
	}
	return urHelpPath(without), true
}

// Whether help may stand as the first word past command's own.
func urHelpIsArgument(command *urhelp.Command) bool {
	return slices.ContainsFunc(command.Forms, func(form *urhelp.Form) bool {
		return slices.Contains(form.Words, "help") || 0 < len(form.Arguments) && !urHelpNoWord.MatchString(form.Arguments[0])
	})
}

// words without options.
func urPlainWords(words []string) []string {
	return slices.DeleteFunc(slices.Clone(words), func(word string) bool { return strings.HasPrefix(word, "-") })
}

// helpAsked for a command that reads its own words, args being those past its name.
func urRawHelpAsked(name string, args []string) (command []string, ok bool) {
	whole := []string{name}
	if len(args) == 0 {
		return nil, false
	}
	last := args[len(args)-1]
	switch name {
	case "claude":
		// anything after the first word may be Claude Code's
		return whole, urhelp.Asked(args[:1])
	case "ls", "cat", "grep":
		if _, args = takeUrNetwork(args); len(args) == 0 {
			return nil, false
		}
		// -h with more is ls's sizes, and grep's names left out
		asks := func(word string) bool { return urhelp.Asked([]string{word}) && (word != "-h" || len(args) == 1) }
		return whole, asks(args[0]) || asks(last) && !slices.Contains(args, "--") || name != "grep" && len(args) == 1 && last == "help"
	case "git", "jj":
		_, args = takeUrNetwork(args)
		if len(args) == 0 {
			return nil, false
		}
		if args[0] == "help" || urhelp.Asked(args[:1]) {
			return append(whole, urPlainWords(args[1:])...), true
		}
		if name == "jj" && (args[0] == "setup" || args[0] == "agents") {
			return append(whole, args[0]), urhelp.Asked(args)
		}
		if last == "help" && !strings.HasPrefix(args[len(args)-2], "-") {
			// ur git stash help: a command that has others below it takes no such word, but as an option's value
			if group, rest := urHelpCommand(name).Match(append(whole, args[:len(args)-1]...)); len(rest) == 0 && 1 < len(group.Path) && 0 < len(group.Commands) {
				return group.Path, true
			}
		}
		inner, asked, _ := sidecar.GitCommandHelp(name == "jj", args)
		if !asked {
			return nil, false
		}
		path, words := append(whole, inner...), urPlainWords(args)
		if at := slices.Index(words, path[len(path)-1]); 0 < len(inner) && 0 <= at && at+1 < len(words) {
			// git's stash and worktree have commands of their own, which its reading leaves to them
			if found, rest := urHelpCommand(name).Match(append(slices.Clone(path), words[at+1])); len(rest) == 0 {
				return found.Path, true
			}
		}
		return path, true
	}
	// ur bash and ur rg: the options before the script or the pattern
	for 0 < len(args) && strings.HasPrefix(args[0], "-") && args[0] != "--" && args[0] != "-c" {
		if urhelp.Asked(args[:1]) {
			return whole, true
		}
		if args[0] == "--network" {
			args = args[1:]
		}
		args = args[min(1, len(args)):]
	}
	return nil, false
}

// args without the --network that they begin with, and its value.
func takeUrNetwork(args []string) (network string, rest []string) {
	if value, found := strings.CutPrefix(args[0], "--network="); found {
		return value, args[1:]
	}
	if args[0] == "--network" && 1 < len(args) {
		return args[1], args[2:]
	}
	return "", args
}

// Prints the help of the command of these words, which is ur's own for none, and answers the exit status.
func (self *urCli) commandHelp(ctx context.Context, words []string) int {
	if len(words) == 0 {
		self.printHelp(self.stdout)
		return urExitOk
	}
	root := urHelpCommand(words[0])
	if root == nil {
		return self.unknownCommand(words)
	}
	command, rest := root.Match(words)
	if 0 < len(rest) && (words[0] == "git" || words[0] == "jj") {
		// by another name that jj has for it, or one that neither has
		inner, asked, err := sidecar.GitCommandHelp(words[0] == "jj", append(slices.Clone(words[1:]), "--help"))
		if !asked && err != nil {
			fmt.Fprintln(self.stderr, err)
			if near := command.Nearest(rest[0]); near != "" {
				fmt.Fprintf(self.stderr, "hint: did you mean %s?\n", near)
			}
			return urExitUsage
		}
		command, rest = root.Match(append([]string{words[0]}, inner...))
	}
	if 0 < len(rest) && 0 < len(command.Commands) && !command.Takes(rest[0]) {
		return self.wrongUse(words)
	}
	io.WriteString(self.stdout, urhelp.Embedded().Page(root, command))
	if words[0] == "rg" {
		// ripgrep's own text for its options, which ours leaves to it
		fmt.Fprintln(self.stdout)
		return runUrRg(ctx, self, []string{"--help"}, false)
	}
	return urExitOk
}

// Says on standard error what is wrong with args, the words past ur, that a command of ur doesn't take.
func (self *urCli) wrongUse(args []string) int {
	root := urHelpCommand(args[0])
	if root == nil {
		return self.unknownCommand(args)
	}
	command, _ := root.Match(args)
	return self.refuse(command, urhelp.Problem(root, command, args))
}

// said is what is wrong, in one line.
func (self *urCli) refuse(command *urhelp.Command, said string) int {
	fmt.Fprintf(self.stderr, "%s\n\nUsage:\n%s\n%s -h tells more\n", urTerminalText(said), command.Usage(), command.Name())
	return urExitUsage
}

// A first word that is no command of ur.
func (self *urCli) unknownCommand(words []string) int {
	if said := urGuessedCommand(words); said != "" {
		fmt.Fprintln(self.stderr, said)
		return urExitUsage
	}
	names := []string{}
	for name := range urHelpCommands() {
		names = append(names, name)
	}
	slices.Sort(names)
	said := fmt.Sprintf("ur has no command %q", words[0])
	near, inner := urhelp.Nearest(words[0], names), strings.Fields(words[0])
	switch {
	case strings.HasPrefix(words[0], "-"):
		said = fmt.Sprintf("ur has no option %s: a command's own options come after it", words[0])
	case near != "":
		said += ": did you mean ur " + near + "?"
	case 1 < len(inner) && slices.Contains(names, inner[0]):
		said += ": did you mean ur " + strings.Join(inner, " ") + ", without the quotes?"
	}
	fmt.Fprintf(self.stderr, "%s\n\nur -h lists every command\n", urTerminalText(said))
	return urExitUsage
}

// Every command, by what a person wants to do.
func (self *urCli) printHelp(out io.Writer) {
	notice := ""
	if !self.container && !urSetupHasNetwork(self) {
		// known by the instance's own file alone, so that help asks no daemon
		notice = urHelpSignIn
	}
	io.WriteString(out, urhelp.Embedded().ProgramPage(urHelpCommands(), notice))
}

// Every command's help as data, which ur-help-data writes for the docs.
func HelpData() *urhelp.Data {
	return urhelp.Embedded().Data(urHelpCommands())
}

// What ur help tells an agent in a run of one of its commands, whose usage there is its own: the command's text, with the
// options and the examples that fit that.
func urAgentCommandText(words []string, usage string) string {
	book := urhelp.Embedded()
	if book.Text(words) == nil {
		return ""
	}
	command := urhelp.NewCommand(words[0], "  "+urAgentLine(usage), "")
	inner, _ := command.Match(words)
	return book.PageForUsage(command, inner)
}

// Whether the program's own parser takes words, which are those past ur, and why not. Nothing runs.
func urParses(words []string) error {
	name := words[0]
	command := urCommands[name]
	switch {
	case name == "git" || name == "jj" && 1 < len(words) && words[1] != "setup" && words[1] != "agents":
		_, args := takeUrNetwork(append(slices.Clone(words[1:]), ""))
		_, _, err := sidecar.GitCommandHelp(name == "jj", args[:len(args)-1])
		return err
	case name == "bash":
		_, err := parseUrBash(words[1:])
		return err
	case name == "rg" || name == "grep":
		return sidecar.CheckRgArgs(&sidecar.RgArgs{Args: urAfterNetwork(words[1:]), Grep: name == "grep"})
	case command != nil && command.raw != nil && name != "jj":
		return nil
	}
	root := urHelpCommand(name)
	inner, _ := root.Match(words)
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	for _, form := range inner.Forms {
		line, _, _ := strings.Cut(form.Text, " < ")
		if _, err := parser.ParseArgs("Usage:\n  "+line+"\n", words, ""); err == nil {
			return nil
		}
	}
	return errors.New(urhelp.Problem(root, inner, words))
}

func urAfterNetwork(args []string) []string {
	if 0 < len(args) && strings.HasPrefix(args[0], "--network=") {
		return args[1:]
	}
	return args
}
