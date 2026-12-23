package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A remote host with its open agents and its models, whose launch answers as the daemon does.
type testUrRemoteStart struct {
	t        *testing.T
	agents   []sidecar.HarnessManageAgent
	launched []sidecar.HarnessRemoteLaunch
	fail     error
}

func (self *testUrRemoteStart) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	p := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Harness != "enclave:studio" || p.View != "view" {
		self.t.Fatalf("unexpected call: %s %+v", method, p)
	}
	reply := result.(*sidecar.HarnessRemoteReply)
	switch p.Operation {
	case "manage":
		reply.Agents = self.agents
	case "models":
		reply.Picker = &sidecar.InferPicker{Pick: "local-small-off", Rows: []*sidecar.InferPickerRow{
			{Id: "local-small-off", Privacy: "On this device"},
			{Id: "local-small-off+local-wide-high", Mentor: &sidecar.InferModelsEntry{}},
			{Id: "chutes-gone-high", Disabled: "No longer offered"},
		}}
	case "launch":
		launch := sidecar.HarnessRemoteLaunch{}
		if err := json.Unmarshal(p.Body, &launch); err != nil {
			self.t.Fatal(err)
		}
		self.launched = append(self.launched, launch)
		if self.fail != nil {
			return self.fail
		}
		row := sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: launch.Name, Model: launch.Model}
		self.agents = append(self.agents, row)
		reply.Agent = row.Id.String()
	default:
		self.t.Fatalf("unexpected operation %s", p.Operation)
	}
	return nil
}

// A terminal starts an agent only where the host has none it asked for, only on the person's own words, and once.
func TestUrHarnessRemoteStart(t *testing.T) {
	refused := errors.New("refused there")
	open := func(names ...string) []sidecar.HarnessManageAgent {
		rows := []sidecar.HarnessManageAgent{}
		for _, name := range names {
			rows = append(rows, sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: name, Model: "local-small-off"})
		}
		return rows
	}
	asked := []sidecar.HarnessRemoteLaunch{{Name: "builder", Model: "local-small-off", Instructions: "Keep the build green."}}
	for _, c := range []struct {
		what        string
		open        []sidecar.HarnessManageAgent
		name, model string
		lines       []string
		launched    []sidecar.HarnessRemoteLaunch
		chosen      string
		fail, err   error
		says        []string
		saysNot     []string
	}{
		{what: "an empty host", lines: []string{"builder", "local-small-off", "Keep the build green."}, launched: asked, chosen: "builder",
			says: []string{`"local-small-off"  "On this device"  ""  suggested`, `Start agent "builder" on model "local-small-off" at enclave:studio?`}, saysNot: []string{"local-wide-high", "chutes-gone-high"}},
		{what: "a name no open agent has", open: open("linter", "writer"), name: "builder", model: "local-small-off", lines: []string{"Keep the build green."}, launched: asked, chosen: "builder", saysNot: []string{"linter"}},
		{what: "an open agent's name", open: open("linter", "builder"), name: "builder", chosen: "builder"},
		{what: "an open agent on another model", open: open("builder"), name: "builder", model: "local-wide-high", err: errors.New(`agent "builder" is open on model "local-small-off", and attaching changes no model`)},
		{what: "no name given for an empty host", lines: []string{""}, err: errUrHarnessNotStarted},
		{what: "nothing said for it to do", name: "builder", model: "local-small-off", lines: []string{" "}, err: errUrHarnessNotStarted},
		{what: "a start the host refuses", name: "builder", model: "local-small-off", lines: []string{"Keep the build green."}, launched: asked, fail: refused, err: refused},
	} {
		cli, _, _ := newTestUrCli("unreachable")
		host := &testUrRemoteStart{t: t, agents: c.open, fail: c.fail}
		tty := &testTty{lines: c.lines}
		remote := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true}, name: "enclave:studio", handle: "view", client: host}
		row, err := remote.choose(t.Context(), tty, c.open, c.name, c.model)
		if (err == nil) != (c.err == nil) || err != nil && err.Error() != c.err.Error() || row.Name != c.chosen {
			t.Errorf("%s: chose %+v, %v", c.what, row, err)
		}
		if !slices.EqualFunc(host.launched, c.launched, func(a, b sidecar.HarnessRemoteLaunch) bool {
			return a.Name == b.Name && a.Model == b.Model && a.Instructions == b.Instructions && a.Tools == nil && a.Budget == nil
		}) {
			t.Errorf("%s: started %+v", c.what, host.launched)
		}
		for _, text := range c.says {
			if !strings.Contains(tty.written.String(), text) {
				t.Errorf("%s: the terminal lacks %q: %s", c.what, text, tty.written.String())
			}
		}
		for _, text := range c.saysNot {
			if strings.Contains(tty.written.String(), text) {
				t.Errorf("%s: the terminal shows %q: %s", c.what, text, tty.written.String())
			}
		}
	}
}
