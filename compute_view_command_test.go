//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A view's signed command, read back as the network and the query it was made for (compute_view_command.go).

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Each view's command reads back as the network and the query it was written from. A body that names no network,
// another key, an empty value, a number, a key twice or a space the writer leaves out is refused, so the page a person
// allows it on shows all it reads; and a path that is no view has no command.
func TestComputeViewCommandNamesItsNetworkAndQuery(t *testing.T) {
	networkId := NewId()
	commands := []*AdminCommand{}
	for _, made := range []func() (*AdminCommand, error){
		func() (*AdminCommand, error) { return ComputeSpendCommand(networkId, ComputeSpendByNone) },
		func() (*AdminCommand, error) { return ComputeSpendCommand(networkId, ComputeSpendByAgent) },
		func() (*AdminCommand, error) { return ComputeChargesCommand(networkId, "") },
		func() (*AdminCommand, error) { return ComputeStatementCommand(networkId, "2026-11") },
		func() (*AdminCommand, error) { return ComputeTermsCommand(networkId) },
	} {
		command, err := made()
		if err != nil {
			t.Fatal(err)
		}
		commands = append(commands, command)
	}
	for i, want := range []string{"days=30", "by=agent&days=30", "limit=" + commandLimit(t), "month=2026-11", ""} {
		command := commands[i]
		view, err := ParseComputeViewCommand(command.Path, command.Body)
		if err != nil || command.Method != "GET" || view.NetworkId != networkId || view.Query.Encode() != want {
			t.Errorf("%s of %s: %+v, %v, want %s", command.Path, command.Body, view, err, want)
		}
	}
	id := networkId.String()
	for _, body := range []string{
		``, `{}`, `null`, `[]`, `{"days":"30"}`, `{"days":30,"network":"` + id + `"}`, `{"days":"","network":"` + id + `"}`,
		`{"month":"2026-11","network":"` + id + `"}`, `{"network":"` + id + `","days":"30"}`, `{"network": "` + id + `"}`,
		`{"network":"` + id + `","network":"` + id + `"}`, `{"network":"` + Id{}.String() + `"}`, `{"network":"home"}`,
	} {
		if view, err := ParseComputeViewCommand("/compute/spend", []byte(body)); !errors.Is(err, ErrComputeViewCommand) {
			t.Errorf("%s was read as %+v: %v", body, view, err)
		}
	}
	if _, err := ParseComputeViewCommand("/compute/checkout", commands[0].Body); !errors.Is(err, ErrComputeViewCommand) {
		t.Errorf("checkout has a view command: %v", err)
	}
	for _, refused := range []func() (*AdminCommand, error){
		func() (*AdminCommand, error) { return ComputeSpendCommand(networkId, "device") },
		func() (*AdminCommand, error) { return ComputeChargesCommand(networkId, "a cursor\n") },
		func() (*AdminCommand, error) { return ComputeStatementCommand(networkId, "11-2026") },
	} {
		if command, err := refused(); err == nil {
			t.Errorf("a query api refuses became the command %s", command.Body)
		}
	}
}

// The page size the command asks the ledger for when it is given none.
func commandLimit(t *testing.T) string {
	t.Helper()
	limit, err := json.Marshal(DefaultComputeClientSettings().ChargesPageRowCount)
	if err != nil {
		t.Fatal(err)
	}
	return string(limit)
}

// An answer the person's own sign-in read is taken in place of the device's own request, for its route alone, and is
// held to the checks of an answer the device fetched; a caller that is not the person hands in none.
func TestComputeViewTakesThePersonsAnswer(t *testing.T) {
	api := &SidecarApi{settings: DefaultSidecarSettings()}
	month := []byte(`{"month":"2026-11","rows":[],"lots":[],"reserves":[]}`)
	ctx, err := withComputeViewAnswer(t.Context(), computeStatementRoute, month, true)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := api.ComputeStatement(ctx, "2026-11")
	if err != nil || statement.Month != "2026-11" {
		t.Fatalf("the person's statement reads %+v: %v", statement, err)
	}
	if _, err := api.ComputeStatement(ctx, "2026-10"); err == nil || !strings.Contains(err.Error(), "another month") {
		t.Errorf("November's answer passed for October's: %v", err)
	}
	ctx, err = withComputeViewAnswer(t.Context(), computeStatementRoute, []byte(`{"month":`), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.ComputeStatement(ctx, "2026-11"); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("a torn answer: %v", err)
	}
	if ctx, err := withComputeViewAnswer(t.Context(), computeSpendRoute, month, false); !errors.Is(err, errComputeViewAnswer) || ctx != nil {
		t.Errorf("another caller handed in an answer: %v", err)
	}
	if ctx, err := withComputeViewAnswer(context.Background(), computeSpendRoute, nil, false); err != nil || ctx != context.Background() {
		t.Errorf("a read without an answer: %v", err)
	}

	// an app names the view by its path, and one that is no view, or holds no answer, is refused
	if ctx, err = ContextWithComputeViewAnswer(t.Context(), "/compute/statement", month); err != nil {
		t.Fatal(err)
	}
	if statement, err := api.ComputeStatement(ctx, "2026-11"); err != nil || statement.Month != "2026-11" {
		t.Errorf("the app's statement reads %+v: %v", statement, err)
	}
	for path, body := range map[string][]byte{"/compute/checkout": month, "/compute/spend": nil} {
		if ctx, err := ContextWithComputeViewAnswer(t.Context(), path, body); !errors.Is(err, ErrComputeViewCommand) || ctx != nil {
			t.Errorf("%s took %d bytes for a view's answer: %v", path, len(body), err)
		}
	}
}
