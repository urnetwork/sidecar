package urhelp

import (
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
)

// The group of ur -h whose commands a person has no need to type.
const othersGroupTitle = "What agents, git and apps run themselves"

// Everything that help says, as data, for the docs that show every command. It is the same from run to run.
type Data struct {
	Summary   string   `json:"summary"`
	Sentences []string `json:"sentences"`
	// The groups of ur -h, in its order.
	Groups []*GroupData `json:"groups"`
	// What goes with every command.
	Options []*EntryData `json:"options"`
	// Every command and each one below it, sorted by its words.
	Commands []*CommandData `json:"commands"`
}

type GroupData struct {
	Title string `json:"title"`
	// The first word of each command, in the order ur -h has them.
	Commands []string `json:"commands"`
	// Agents, git and apps start these, and not a person.
	StartedByOthers bool `json:"started_by_others,omitempty"`
}

// One command: what its page has, before it is set in lines.
type CommandData struct {
	// Its first word, and the ones below that.
	Command         string `json:"command"`
	Subcommand      string `json:"subcommand,omitempty"`
	Group           string `json:"group"`
	StartedByOthers bool   `json:"started_by_others,omitempty"`
	Summary         string `json:"summary"`
	// Its own usage lines, none where only the commands below it run.
	Usage []string `json:"usage"`
	// Its paragraphs.
	Sentences []string `json:"sentences"`
	// What it has below it, as the words to type after its own.
	Commands []*EntryData `json:"commands"`
	Options  []*EntryData `json:"options"`
	Examples []*EntryData `json:"examples"`
	// Commands, as a person types them.
	SeeAlso []string `json:"see_also"`
}

type EntryData struct {
	Term string `json:"term"`
	Text string `json:"text"`
}

// The texts of commands, those by their first word.
func (self *Book) Data(commands map[string]*Command) *Data {
	data := &Data{Summary: self.Program.Summary, Sentences: paragraphs(self.Program.Body), Groups: []*GroupData{}, Options: entryData(self.Program.Options), Commands: []*CommandData{}}
	groups := map[string]*GroupData{}
	for _, group := range self.Groups {
		one := &GroupData{Title: group.Title, Commands: []string{}, StartedByOthers: group.Title == othersGroupTitle}
		for _, name := range group.Names {
			if commands[name] != nil {
				one.Commands, groups[name] = append(one.Commands, name), one
			}
		}
		data.Groups = append(data.Groups, one)
	}
	for _, name := range slices.Sorted(maps.Keys(commands)) {
		group := groups[name]
		if group == nil {
			group = &GroupData{}
		}
		for _, command := range commands[name].All() {
			data.Commands = append(data.Commands, self.commandData(command, group))
		}
	}
	slices.SortFunc(data.Commands, func(a *CommandData, b *CommandData) int {
		return strings.Compare(a.Command+" "+a.Subcommand, b.Command+" "+b.Subcommand)
	})
	return data
}

func (self *Book) commandData(command *Command, group *GroupData) *CommandData {
	text := self.Text(command.Path)
	if text == nil {
		text = &Text{Summary: command.Summary}
	}
	data := &CommandData{
		Command: command.Path[0], Subcommand: strings.Join(command.Path[1:], " "), Group: group.Title, StartedByOthers: group.StartedByOthers,
		Summary: text.Summary, Usage: []string{}, Sentences: paragraphs(text.Body), SeeAlso: []string{},
		Commands: entryData(self.commandEntries(command, text)), Options: entryData(self.optionEntries(command)), Examples: entryData(text.Examples),
	}
	for _, form := range command.Forms {
		data.Usage = append(data.Usage, form.Text)
	}
	for _, also := range text.SeeAlso {
		data.SeeAlso = append(data.SeeAlso, usageProgram+strings.Join(also, " "))
	}
	return data
}

func entryData(entries []*Entry) []*EntryData {
	data := []*EntryData{}
	for _, entry := range entries {
		data = append(data, &EntryData{Term: entry.Term, Text: entry.Text})
	}
	return data
}

// The paragraphs of a text's sentences, each in one line.
func paragraphs(body string) []string {
	said := []string{}
	for paragraph := range strings.SplitSeq(body, "\n\n") {
		if words := strings.Fields(paragraph); 0 < len(words) {
			said = append(said, strings.Join(words, " "))
		}
	}
	return said
}

// Writes it as JSON that a person can read a change of.
func (self *Data) Write(out io.Writer) error {
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	return encoder.Encode(self)
}
