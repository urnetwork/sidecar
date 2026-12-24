// ur memory: what a person's agents have written down for the next ones (DESIGN-COMPUTE §31.12, §33.7), over the
// harness.memory method the apps' Memory page calls:
//
//	ur memory ls [--older] [--json] [--network=<net>]    the notes, newest first; --older, those from before them
//	ur memory delete <note> [--network=<net>]            deletes one by its id, asked on /dev/tty
//	ur memory clear [--network=<net>]                    deletes every one, asked on /dev/tty
//	ur memory (on | off) [--network=<net>]               whether agents may write new ones
//
// ur memory note is an agent's own command (HarnessCommandUsage) and runs before this one. The daemon gives the notes to
// the person alone and changes them only as the reader saw them: one written since makes it refuse. An agent wrote a
// note's text, so it goes out through HarnessSanitizeLine.
//
// Where a removed device wrote much, the notes from before it may not have been read (HarnessMemory.OlderBelow). ls says
// so, and --older reads on until it finds them. No agent is given them, and no edit reaches them.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMemoryOlderWords = "Older notes weren't read yet: ur memory ls --older shows them.\n"

func init() {
	registerUrCommand(&urCommand{
		name: "memory",
		usage: "  ur memory ls [--older] [--json] [--network=<net>]\n" +
			"  ur memory delete <note> [--network=<net>]\n" +
			"  ur memory clear [--network=<net>]\n" +
			"  ur memory (on | off) [--network=<net>]",
		summary: "list and delete what your agents remember, or stop them remembering",
		run:     runUrMemory,
	})
}

// What the daemon holds, or what it holds after edit.
func callUrMemory(ctx context.Context, cli *urCli, network string, edit *sidecar.HarnessMemoryEdit) (*sidecar.HarnessMemory, error) {
	memory := &sidecar.HarnessMemory{}
	params := &sidecar.HarnessMemoryParams{Network: network, Edit: edit}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodMemory, params, true, memory); err != nil {
		return nil, err
	}
	return memory, nil
}

func runUrMemory(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	memory, err := callUrMemory(ctx, cli, network, nil)
	if err != nil {
		return err
	}
	if options["ls"] == true {
		asJson := urOptionBool(options, "--json")
		if !urOptionBool(options, "--older") {
			return printUrMemory(cli, memory, asJson)
		}
		older, err := readUrOlderMemory(ctx, cli, network, memory.OlderBelow)
		if err != nil {
			return err
		}
		return printUrOlderMemory(cli, older, asJson)
	}
	edit := &sidecar.HarnessMemoryEdit{Vault: memory.Vault, Version: memory.Version}
	question, done := "", ""
	switch {
	case options["delete"] == true:
		id, err := sidecar.ParseId(urOptionString(options, "<note>"))
		if err != nil {
			return errors.New("name a note by its id, as ur memory ls shows it")
		}
		i := slices.IndexFunc(memory.Entries, func(note sidecar.HarnessMemoryEntry) bool { return note.Id == id })
		if i < 0 {
			return errors.New("no note has this id: ur memory ls shows them")
		}
		edit.Entry = id
		question, done = fmt.Sprintf("delete the note \"%s\"?", sidecar.HarnessSanitizeLine(memory.Entries[i].Text)), "deleted"
	case options["clear"] == true:
		if len(memory.Entries) == 0 {
			printUrMemoryNotes(cli, memory)
			return nil
		}
		edit.RemoveAll = true
		question, done = fmt.Sprintf("delete all %d notes?", len(memory.Entries)), "deleted"
	default:
		disable := options["off"] == true
		edit.Disable = &disable
		question, done = "let your agents write new notes?", "memory is on"
		if disable {
			question, done = "stop your agents writing new notes? the ones there stay until you delete them", "memory is off"
		}
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	changed, err := callUrMemory(ctx, cli, network, edit)
	if err != nil {
		return err
	}
	cli.printf("%s\n", done)
	if edit.RemoveAll && changed.OlderBelow != 0 {
		// they aren't in the list that was cleared
		cli.printf(urMemoryOlderWords)
	}
	return nil
}

// The notes as a person reads them, or as the daemon answered them.
func printUrMemory(cli *urCli, memory *sidecar.HarnessMemory, asJson bool) error {
	if asJson {
		return printUrMailJson(cli, memory)
	}
	if memory.Disabled {
		cli.printf("memory is off: nothing new is written\n")
	}
	printUrMemoryNotes(cli, memory)
	return nil
}

// The notes from before the ones in use, asked for again while a read ends without having found them. below is 0 where
// the memory was read to its end, and nothing is asked then.
func readUrOlderMemory(ctx context.Context, cli *urCli, network string, below uint64) (*sidecar.HarnessMemory, error) {
	older := &sidecar.HarnessMemory{Entries: []sidecar.HarnessMemoryEntry{}}
	for reached := below; reached != 0; reached = older.OlderBelow {
		next := &sidecar.HarnessMemory{}
		params := &sidecar.HarnessMemoryParams{Network: network, Below: below}
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodMemory, params, true, next); err != nil {
			return nil, err
		}
		older = next
		if 0 < len(older.Entries) || reached <= older.OlderBelow {
			break
		}
	}
	return older, nil
}

func printUrOlderMemory(cli *urCli, older *sidecar.HarnessMemory, asJson bool) error {
	switch {
	case asJson:
		return printUrMailJson(cli, older)
	case 0 < len(older.Entries):
		cli.printf("Your agents don't use these older notes, and they can't be changed:\n")
		printUrMemoryNotes(cli, &sidecar.HarnessMemory{Entries: older.Entries})
	case older.OlderBelow != 0:
		return errors.New("the older notes couldn't be read to their end: try again")
	default:
		cli.printf("there are no older notes\n")
	}
	return nil
}

// A line for each note, and one where older ones weren't read.
func printUrMemoryNotes(cli *urCli, memory *sidecar.HarnessMemory) {
	if len(memory.Entries) == 0 && memory.OlderBelow == 0 {
		cli.printf("nothing is remembered\n")
	}
	for _, note := range memory.Entries {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %-10s  %s",
			note.Id, time.UnixMilli(note.TimeMillis).Local().Format("2006-01-02 15:04"), note.Kind, note.Text)))
	}
	if memory.OlderBelow != 0 {
		cli.printf(urMemoryOlderWords)
	}
}
