//go:build !sidecar_http && !ios_extension

// The notes and settings of a takeout: what the person's agents remember, the instructions the person gave them, and the
// settings of theirs that mean something outside this network. Everything else in the settings file is a key, a grant or a
// device's own and stays out. The calendars are links to where the person keeps them, which the index says.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The keys of the member's settings file that a copy has.
var takeoutSettingKeys = []string{"models", "approvals", "claims", "record"}

// The notes and settings' part of a takeout.
type takeoutSettingsSection struct {
	sidecar *Sidecar
}

// Says that this section is the notes and settings.
func (self *takeoutSettingsSection) partKind() TakeoutPartKind {
	return TakeoutPartSettings
}

// Gathers the agents' notes, instructions, settings and calendar links and visits them as files, noting what couldn't be read.
func (self *takeoutSettingsSection) walk(ctx context.Context, walk takeoutWalk) error {
	texts := []*takeoutText{}
	// each one that can't be read costs itself alone. order is what the keys of its files begin with
	read := func(order string, name string, read func() ([]*takeoutText, error)) error {
		found, err := read()
		switch {
		case ctx.Err() != nil || takeoutAway(err):
			return err
		case errors.Is(err, ErrSidecarClosed), errors.Is(err, ErrSidecarStoreLocked):
			return fmt.Errorf("%w: %w", errTakeoutAway, err)
		case errors.Is(err, ErrHarnessConfigNoVault):
			return nil
		case err != nil:
			walk.unread("", takeoutPartFolder(TakeoutPartSettings)+"/"+name, err)
			walk.unknown(takeoutKey(TakeoutPartSettings, order))
			return nil
		}
		for _, text := range found {
			text.order = order
		}
		texts = append(texts, found...)
		return nil
	}
	if err := read("1", "instructions.txt", func() ([]*takeoutText, error) {
		instructions, err := self.sidecar.HarnessInstructions(ctx)
		if err != nil || instructions.Text == "" {
			return nil, err
		}
		return []*takeoutText{{name: "instructions.txt", text: instructions.Text, time: instructions.ChangedAt}}, nil
	}); err != nil {
		return err
	}
	if err := read("2", "notes.txt", func() ([]*takeoutText, error) {
		memory, err := self.sidecar.HarnessMemory(ctx)
		if err != nil || memory == nil || len(memory.Entries) == 0 {
			return nil, err
		}
		content, err := json.MarshalIndent(memory.Entries, "", "  ")
		if err != nil {
			return nil, err
		}
		notes := strings.Builder{}
		for _, entry := range memory.Entries {
			fmt.Fprintf(&notes, "%s\r\n%s\r\n", time.UnixMilli(entry.TimeMillis).UTC().Format("2006-01-02 15:04 UTC"), entry.Text)
			for _, line := range []string{entry.Why, entry.How} {
				if line != "" {
					notes.WriteString(line + "\r\n")
				}
			}
			notes.WriteString("\r\n")
		}
		return []*takeoutText{{name: "notes.json", text: string(content), aside: true}, {name: "notes.txt", text: notes.String(), holds: int64(len(memory.Entries))}}, nil
	}); err != nil {
		return err
	}
	if err := read("3", "settings.json", func() ([]*takeoutText, error) {
		store, err := self.sidecar.MemberHarnessConfig()
		if err != nil {
			return nil, err
		}
		config, err := store.Read(ctx)
		if err != nil {
			return nil, err
		}
		settings := map[string]json.RawMessage{}
		for _, key := range takeoutSettingKeys {
			if value, ok := config.Key(key); ok {
				settings[key] = value
			}
		}
		if len(settings) == 0 {
			return nil, nil
		}
		content, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return nil, err
		}
		return []*takeoutText{{name: "settings.json", text: string(content), time: time.UnixMilli(config.TimeMillis)}}, nil
	}); err != nil {
		return err
	}
	// always, since nobody can tell whether there are any
	walk.leave(TakeoutLeftCalendars, 1)
	if len(texts) == 0 {
		return nil
	}
	if err := walk.visit(takeoutPartReadme(TakeoutPartSettings)); err != nil {
		return err
	}
	for _, text := range texts {
		sum := sha256.Sum256([]byte(text.text))
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(TakeoutPartSettings, text.order+text.name), name: takeoutPartFolder(TakeoutPartSettings) + "/" + text.name,
			stamp: fmt.Sprintf("%x", sum[:16]), byteCount: int64(len(text.text)), time: text.time, aside: text.aside, holds: text.holds, table: true,
			write: func(ctx context.Context, out io.Writer) error {
				_, err := io.WriteString(out, text.text)
				return err
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// A small file of this part, as it was read at the walk.
type takeoutText struct {
	order string
	name  string
	text  string
	time  time.Time
	aside bool
	holds int64
}
