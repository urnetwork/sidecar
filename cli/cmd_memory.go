// ur memory: what a person's agents have written down for the next ones (DESIGN-COMPUTE §31.12, §33.7), over the
// harness.memory method the apps' Memory page calls:
//
//	ur memory ls [--json] [--network=<net>]              the notes, newest first
//	ur memory delete <note> [--network=<net>]            deletes one by its id, asked on /dev/tty
//	ur memory clear [--network=<net>]                    deletes every one, asked on /dev/tty
//	ur memory (on | off) [--network=<net>]               whether agents may write new ones
//
// ur memory note is an agent's own command (HarnessCommandUsage) and runs before this one. The daemon gives the notes to
// the person alone and changes them only as the reader saw them: one written since makes it refuse. An agent wrote a
// note's text, so it goes out through HarnessSanitizeLine.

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

func init() {
	registerUrCommand(&urCommand{
		name: "memory",
		usage: "  ur memory ls [--json] [--network=<net>]\n" +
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
		return printUrMemory(cli, memory, urOptionBool(options, "--json"))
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
			cli.printf("nothing is remembered\n")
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
	if _, err := callUrMemory(ctx, cli, network, edit); err != nil {
		return err
	}
	cli.printf("%s\n", done)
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
	if len(memory.Entries) == 0 {
		cli.printf("nothing is remembered\n")
	}
	for _, note := range memory.Entries {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %-10s  %s",
			note.Id, time.UnixMilli(note.TimeMillis).Local().Format("2006-01-02 15:04"), note.Kind, note.Text)))
	}
	return nil
}
