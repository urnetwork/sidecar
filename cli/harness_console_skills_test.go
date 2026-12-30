// Local, synthetic catalogue and approvals for the attended import console.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Bare ur import receives raw input only from its separately opened terminal.
type testSkillTty struct {
	urTty
	raw    bytes.Buffer
	closed bool
}

func (self *testSkillTty) Close() error { self.closed = true; return nil }

func (self *testSkillTty) chooseSkill(ctx context.Context, cli *urCli, network string) (bool, error) {
	chunks := make(chan []byte, 1)
	chunks <- []byte("\x04")
	close(chunks)
	return true, cli.skillKeys(ctx, network, &urHarnessConsoleTerminal{output: &self.raw}, urHarnessConsoleSize{columns: 80, rows: 18}, chunks)
}

func TestUrImportSkillsConsole(t *testing.T) {
	ctx := t.Context()
	var imports, acknowledged, opens atomic.Int32
	var changed, empty, unpriced, unread, away atomic.Bool
	skill := sidecar.ProgramFeaturedSkill{
		Name: "superpowers", Category: "Engineering", Summary: "Review a change", Detail: "Synthetic description.\x1b[2J",
		Repo: "obra/superpowers", Commit: strings.Repeat("a", 40), TreeSha256: strings.Repeat("00", 32), Harness: "claude",
		Commands: map[string]string{"/fixture": "Check the fixture."},
		Folders:  []sidecar.ProgramFeaturedFolder{{Path: "skills", Licence: "Apache-2.0", Attribution: "Example author"}},
	}
	const price = 120_000_000
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.DaemonMethodPackFeatured, sidecar.DaemonMethodPackDetect, sidecar.DaemonMethodPackGet,
			sidecar.DaemonMethodComputeDisclosureList, sidecar.DaemonMethodComputeDisclosureOpen, sidecar.DaemonMethodComputeDisclosureAck} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var scope struct {
					Network string `json:"network"`
				}
				if json.Unmarshal(call.Params, &scope) != nil || scope.Network != "net" {
					return nil, sidecar.ErrProgramImportTree
				}
				switch method {
				case sidecar.DaemonMethodPackFeatured:
					if call.Confirmed {
						return nil, sidecar.ErrProgramImportChanged
					}
					if empty.Load() {
						return []sidecar.ProgramImportCard{}, nil
					}
					other := skill
					other.Name = "spec-kit"
					if unpriced.Load() {
						return []sidecar.ProgramImportCard{{Skill: skill}, {Skill: other}}, nil
					}
					if unread.Load() {
						return []sidecar.ProgramImportCard{{Skill: skill, PriceUnread: true}, {Skill: other, PriceUnread: true}}, nil
					}
					return []sidecar.ProgramImportCard{{Skill: skill, PricePerHour: price}, {Skill: other, PricePerHour: price}}, nil
				case sidecar.DaemonMethodComputeDisclosureList:
					if call.Confirmed {
						return nil, sidecar.ErrProgramImportChanged
					}
					return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{
						{Id: "import:enclave", Version: 2, Summary: "An import can read your repositories.", Asks: true, Covered: acknowledged.Load() > 0},
						{Id: "enclave:hippius", Version: 1, Summary: "Provider notice.", Asks: true, Covered: true},
					}}, nil
				case sidecar.DaemonMethodComputeDisclosureOpen, sidecar.DaemonMethodComputeDisclosureAck:
					var request sidecar.DaemonComputeDisclosureActParams
					if json.Unmarshal(call.Params, &request) != nil || !call.Confirmed || request.Id != "import:enclave" || request.Version != 2 {
						return nil, sidecar.ErrProgramImportChanged
					}
					if method == sidecar.DaemonMethodComputeDisclosureOpen {
						opens.Add(1)
					} else if opens.Load() == 1 {
						acknowledged.Add(1)
					}
					return &sidecar.DaemonComputeDisclosureActReply{}, nil
				}
				var request sidecar.ProgramPackRequest
				if json.Unmarshal(call.Params, &request) != nil {
					return nil, sidecar.ErrProgramImportTree
				}
				if method == sidecar.DaemonMethodPackGet {
					if !call.Confirmed || request.Reference == nil || request.Reference.Name != skill.Name || request.Reference.Fields.GetCommit() != skill.Commit ||
						request.Offer == nil || request.Offer.PricePerHour != price || request.Offer.Provider != "hippius" || acknowledged.Load() != 1 {
						return nil, sidecar.ErrProgramImportChanged
					}
					imports.Add(1)
					return &sidecar.ProgramImportProgress{Phase: "ready"}, nil
				}
				if request.Input != skill.Name || call.Confirmed {
					return nil, sidecar.ErrProgramImportTree
				}
				if away.Load() {
					return nil, errors.New("the price list did not answer")
				}
				offer := &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: price}
				if changed.Load() {
					offer.PricePerHour++
				}
				fields := &protocol.ImportFields{Source: "https://github.com/" + skill.Repo, Harness: skill.Harness, Featured: &protocol.FeaturedRef{Name: skill.Name},
					Commit: skill.Commit, TreeSha256: make([]byte, 32)}
				if unpriced.Load() {
					offer = nil
				}
				return &sidecar.ProgramPackReview{Reference: &sidecar.ProgramImportReference{Name: skill.Name, Task: "build", Fields: fields}, Offer: offer}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	tty := &testSkillTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	cli.stdinIsTerminal = func() bool { return false }
	cli.stdoutIsTerminal = func() bool { return true }
	cli.getenv = func(string) string { return "" }
	if !errors.Is(cli.chooseSkill(ctx, "net"), errUrNoTty) {
		t.Fatal("redirected input accepted")
	}
	cli.stdinIsTerminal = func() bool { return true }
	if code := cli.main(ctx, []string{"ur", "import", "--network=net"}); code != urExitOk || !tty.closed || !strings.Contains(tty.raw.String(), "Featured skills") {
		t.Fatal("bare picker", code, tty.closed, tty.raw.String())
	}
	view := &urHarnessView{cli: cli, agent: &sidecar.HarnessAgentReply{Agent: "agent"}, network: "net", person: true}
	screen := &urHarnessLiveScreen{view: view}
	if err := screen.submit(ctx, "/skills"); err != nil {
		t.Fatal(err)
	}
	menu := screen.skills
	size := urHarnessConsoleSize{columns: 80, rows: 9}
	draw := func() string {
		text := strings.Join(menu.layout(size).rows, "\n")
		if strings.ContainsAny(text, "\x1b\u202e") {
			t.Fatal("displayed untrusted controls")
		}
		return text
	}
	key := func(key urHarnessConsoleKey, text string) bool {
		return menu.receive(ctx, view, &urHarnessConsoleInputEvent{key: key, text: text})
	}
	if !strings.Contains(draw(), "› superpowers") {
		t.Fatal("missing selected skill")
	}
	key(urHarnessKeyDown, "")
	if !strings.Contains(draw(), "› spec-kit") {
		t.Fatal("missing second skill")
	}
	key(urHarnessKeyUp, "")
	draw()
	key(urHarnessKeyEnter, "")
	key(urHarnessKeyText, "y")
	if !strings.Contains(draw(), "read your repositories") || imports.Load() != 0 {
		t.Fatal("first use", draw())
	}
	key(urHarnessKeyPaste, sidecar.HarnessDisclosureAcknowledgment)
	if menu.reply != "" || acknowledged.Load() != 0 {
		t.Fatal("paste acknowledged")
	}
	for _, r := range sidecar.HarnessDisclosureAcknowledgment {
		key(urHarnessKeyText, string(r))
	}
	key(urHarnessKeyEnter, "")
	key(urHarnessKeyText, "y")
	if opens.Load() != 1 || acknowledged.Load() != 1 || imports.Load() != 0 {
		t.Fatal("disclosure and import counts", opens.Load(), acknowledged.Load(), imports.Load(), menu.message)
	}
	card := draw()
	for i := 0; i < 25 && !menu.ask; i++ {
		key(urHarnessKeyPageDown, "")
		card += draw()
	}
	for _, needle := range []string{"/fixture", "Apache-2.0", "https://github.com/obra/superpowers", "per running hour", "Import superpowers into its own enclave? [y/N]"} {
		if !strings.Contains(card, needle) {
			t.Fatalf("missing %q on %s", needle, card)
		}
	}
	key(urHarnessKeyPaste, "y")
	if imports.Load() != 0 || key(urHarnessKeyEscape, "") {
		t.Fatal("Escape or paste submitted")
	}
	reopen := func() {
		var err error
		menu, err = openUrSkillConsole(ctx, view)
		if err != nil {
			t.Fatal(err)
		}
		draw()
		key(urHarnessKeyEnter, "")
	}
	changed.Store(true)
	reopen()
	if !strings.Contains(draw(), "Cannot verify") || menu.ask {
		t.Fatal("price change allowed")
	}
	changed.Store(false)
	reopen()
	size.columns = 22
	size.rows = 160
	draw()
	if menu.ask {
		t.Fatal("clipped confirmation")
	}
	size.columns = 92
	if !strings.Contains(draw(), "[y/N]") {
		t.Fatal("missing question")
	}
	key(urHarnessKeyText, "y")
	key(urHarnessKeyText, "y")
	if imports.Load() != 1 || !strings.Contains(draw(), "ur harness --enclave superpowers") {
		t.Fatal(imports.Load(), menu.message)
	}
	testFeaturedInstallRequest(t, started.socketPath, skill, &imports)

	// with no enclave provider the list and the page still show, and neither offers to import
	unpriced.Store(true)
	menu, err := openUrSkillConsole(ctx, view)
	if err != nil {
		t.Fatal(err)
	}
	if text := draw(); !strings.Contains(text, "› superpowers · Engineering · no enclave provider on this device · Review a change") || strings.Contains(text, "/hour") {
		t.Fatal("a price without a provider", text)
	}
	key(urHarnessKeyEnter, "")
	size.columns = 80
	if text := draw(); !strings.Contains(text, "https://github.com/obra/superpowers") || strings.Contains(text, "[y/N]") || menu.ask || menu.message != "" {
		t.Fatal(text, menu.message)
	}
	key(urHarnessKeyText, "y")
	if imports.Load() != 2 {
		t.Fatal("imported with no provider", imports.Load())
	}
	unpriced.Store(false)

	// where the price list can't be read the skills still show, and choosing one says why there is no review of it. The
	// list back, the same card's review shows its price and asks
	unread.Store(true)
	size.columns = 92
	for _, gone := range []bool{true, false} {
		away.Store(gone)
		if menu, err = openUrSkillConsole(ctx, view); err != nil {
			t.Fatal(err)
		}
		if text := draw(); !strings.Contains(text, "› superpowers · Engineering · price unknown · Review a change") || strings.Contains(text, "/hour") {
			t.Fatal("a price that isn't known", text)
		}
		key(urHarnessKeyEnter, "")
		text := draw()
		if gone && (!strings.Contains(text, "the price list did not answer") || menu.ask) {
			t.Fatal("no reason for no review", text)
		}
		if !gone && (!strings.Contains(text, "$0.12 per running hour") || !strings.Contains(text, "[y/N]") || !menu.ask) {
			t.Fatal("the review of a card with no price", menu.message, text)
		}
		key(urHarnessKeyText, "y")
	}
	if imports.Load() != 3 {
		t.Fatal("imports of what a review showed", imports.Load())
	}
	unread.Store(false)
	empty.Store(true)
	reopen()
	if !strings.Contains(draw(), "no featured skills") || imports.Load() != 3 {
		t.Fatal("empty release was not held")
	}
	view.person = false
	if _, err := openUrSkillConsole(ctx, view); !errors.Is(err, errUrNoTty) {
		t.Fatal("agent reached gallery")
	}
}

// The list and the preview name one price: a machine at $0.024 an hour never reads as $0.02.
func TestSkillPriceKeepsEveryDigit(t *testing.T) {
	for nanoUsd, want := range map[uint64]string{24_000_000: "$0.024/hour", 120_000_000: "$0.12/hour", 0: "no enclave provider on this device"} {
		if text := urSkillPrice(sidecar.ProgramImportCard{PricePerHour: nanoUsd}); text != want {
			t.Fatalf("%d nano-USD an hour: %q, want %q", nanoUsd, text, want)
		}
	}
}
