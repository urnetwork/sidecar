//go:build linux

// The pinned harness as a person has it open: its own program in a terminal, on the pretend model, with what `ur install` wrote.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The models that the two harnesses are set to. Only their names are real.
var harnessModels = map[string]string{"claude": "claude-opus-5-5", "codex": "gpt-5.5"}

// What a person has set up in their harness before ur comes: the first questions answered, the folders trusted, a provider.
func (self *computer) prepareHarness(binary string, model *pretendModel, folders []string) error {
	switch binary {
	case "claude":
		projects := map[string]any{}
		for _, folder := range folders {
			projects[folder] = map[string]any{"hasTrustDialogAccepted": true, "hasCompletedProjectOnboarding": true}
		}
		encoded, err := json.Marshal(map[string]any{"hasCompletedOnboarding": true, "theme": "dark", "projects": projects})
		if err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Join(self.home, ".claude"), 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(self.home, ".claude.json"), encoded, 0o600)
	case "codex":
		config := fmt.Sprintf("model = %q\nmodel_provider = \"pretend\"\ncheck_for_update_on_startup = false\n[model_providers.pretend]\nname = \"Pretend\"\nbase_url = %q\nwire_api = \"responses\"\n",
			harnessModels[binary], model.base+"/v1")
		for _, folder := range folders {
			config += fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", folder)
		}
		if err := os.Mkdir(filepath.Join(self.home, ".codex"), 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(self.home, ".codex", "config.toml"), []byte(config), 0o600)
	}
	return errors.New("no harness " + binary)
}

// One open session: the harness's window, and the name that the harness itself gives the session to its model.
type openHarness struct {
	binary  string
	window  *terminal
	session string
}

// Opens program in folder, and the person answers what it asks at its start. trust: this home's hooks are new to Codex, which asks.
func (self *computer) openHarness(ctx context.Context, binary string, program string, model *pretendModel, folder string, trust bool) (*openHarness, error) {
	environment := append([]string{}, self.environment...)
	if binary == "claude" {
		// Anthropic's own switches: another endpoint, and no traffic that a session doesn't need
		environment = append(environment, "ANTHROPIC_BASE_URL="+model.base, "ANTHROPIC_AUTH_TOKEN=made-up", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_AUTOUPDATER=1")
	}
	window, err := startTerminal(folder, environment, program)
	if err != nil {
		return nil, err
	}
	opened := &openHarness{binary: binary, window: window}
	if err := window.awaitQuiet(ctx, 3*time.Second); err != nil {
		window.close()
		return nil, err
	}
	if binary == "codex" && trust {
		if shown := window.unread(); !strings.Contains(shown, "Hooks need review") {
			window.close()
			return nil, fmt.Errorf("codex doesn't ask about the new hooks: %s", tail(shown, 1200))
		}
		// down to "Trust all and continue"
		window.enter("\x1b[B")
		time.Sleep(500 * time.Millisecond)
		window.enter("\r")
		if err := window.awaitQuiet(ctx, 3*time.Second); err != nil {
			window.close()
			return nil, err
		}
	}
	return opened, nil
}

// The person writes a message and sends it.
func (self *openHarness) say(text string) error {
	if err := self.window.enter(text); err != nil {
		return err
	}
	time.Sleep(700 * time.Millisecond)
	return self.window.enter("\r")
}

func (self *openHarness) close() { self.window.close() }

// The harness's own record of a session: every line of it that holds text.
func (self *computer) recordLines(binary string, session string, text string) ([]string, error) {
	folder := map[string]string{"claude": ".claude/projects", "codex": ".codex/sessions"}[binary]
	lines := []string{}
	err := filepath.WalkDir(filepath.Join(self.home, folder), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".jsonl") || !strings.Contains(filepath.Base(path), session) {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(nil, 32<<20)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), text) {
				lines = append(lines, scanner.Text())
			}
		}
		return scanner.Err()
	})
	return lines, err
}
