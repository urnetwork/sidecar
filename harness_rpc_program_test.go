//go:build !ios_extension && !sidecar_http

// The program member of a management launch (§29.5) crosses both codec ends.
// It supplies no origin or permission to launch.

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// Legacy launches omit the optional member. A present id survives the link beside the inherited origin.
func TestLaunchCommandCarriesProgram(t *testing.T) {
	header := testHarnessPersonHeader()
	caller, receiver, _ := newTestHarnessRpcSession(t, header, HarnessRpcModeManage, nil)
	for _, program := range []string{"", "1023456789abcdef0123456789abcdef"} {
		command := NewHarnessRpcCommand("launch", HarnessRpcLaunchAgent)
		if err := command.SetField("parent", "editor"); err != nil {
			t.Fatal(err)
		}
		if program != "" {
			if err := command.SetField("program", program); err != nil {
				t.Fatal(err)
			}
		}
		if err := caller.WriteCommand(nil, command); err != nil {
			t.Fatal(err)
		}
		got, err := receiver.ReadCommand()
		if err != nil || got == nil || got.Type != HarnessRpcLaunchAgent || got.Id != command.Id ||
			got.Origin == nil || got.Origin.Kind != header.Origin.Kind || got.fields.str("parent") != "editor" {
			t.Fatalf("launch after the link = %+v, %v", got, err)
		}
		if got.fields.str("program") != program || (got.Field("program") == nil) != (program == "") {
			t.Errorf("program after the link = %s, want %q", got.Field("program"), program)
		}
	}
}

// A bad launch is refused before sending and on raw input. Its value stays out of the response.
func TestLaunchCommandRefusesMalformedProgram(t *testing.T) {
	caller, receiver, link := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeManage, nil)
	for _, raw := range []string{
		`null`, `false`, `{}`, `""`, `"almost"`, `"00000000000000000000000000000000"`,
		`"1023456789abcdef0123456789abcdeg"`, `"10234567-89ab-cdef-0123-456789abcdef"`,
	} {
		line := `{"id":"bad","type":"ur_launch_agent","parent":"editor","program":` + raw + `}`
		command, _, err := ParseHarnessRpcCommand([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		if err := caller.WriteCommand(nil, command); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("caller sent %s, error %v", raw, err)
		}
		got, response := testHarnessRpcSend(t, caller, receiver, link, line)
		if got != nil || response == nil || response.Success || response.Id != "bad" ||
			response.Command != HarnessRpcLaunchAgent || !strings.Contains(response.Error, "program") ||
			strings.Contains(response.Error, raw) {
			t.Fatalf("receiver took %s as %+v, response %+v", raw, got, response)
		}
	}
	got, response := testHarnessRpcSend(t, caller, receiver, link, `{"id":"next","type":"ur_list_agents"}`)
	if got == nil || got.Id != "next" || response != nil {
		t.Fatalf("command after refusals = %+v, response %+v", got, response)
	}
}
