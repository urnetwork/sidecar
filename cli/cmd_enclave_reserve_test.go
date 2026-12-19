package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// A toggled month uses the id resolved by the selected network. The
// daemon sees both choices as explicitly confirmed changes.
func TestUrEnclaveReserveCommand(t *testing.T) {
	id := sidecar.NewId()
	stand := newTestUrComputeStand()
	stand.replies[urEnclaveReserveResolve] = []any{map[string]string{"enclave_id": id.String()}}
	stand.replies[sidecar.DaemonMethodComputeReserve] = []any{
		&sidecar.ComputeReserveResult{Reserve: &sidecar.ComputeReserve{EnclaveId: id, Open: true, AmountNanoUsd: 4_320_000_000, LeftNanoUsd: 4_320_000_000}},
		&sidecar.ComputeReserveResult{ReturnedNanoUsd: 2_880_000_000},
		&sidecar.ComputeReserveResult{Unfunded: true, NeedNanoUsd: 4_320_000_000, AvailableNanoUsd: 2_880_000_000},
	}
	cli, out := testUrComputeCli(t, stand)
	for _, choice := range []string{"on", "off"} {
		if code := cli.main(t.Context(), []string{"ur", "enclave", "reserve", "inbox", choice, "--network=work"}); code != urExitOk {
			t.Fatalf("%s: %d %s", choice, code, out.stderr.String())
		}
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{urEnclaveReserveResolve, sidecar.DaemonMethodComputeReserve, urEnclaveReserveResolve, sidecar.DaemonMethodComputeReserve}) || !slices.Equal(confirmed, []bool{false, true, false, true}) {
		t.Fatalf("calls %v %v", calls, confirmed)
	}
	for _, i := range []int{1, 3} {
		change := &sidecar.DaemonComputeReserveParams{}
		if err := json.Unmarshal(params[i], change); err != nil || change.On == nil || *change.On != (i == 1) || change.Network != "work" || change.EnclaveId != id || strings.Contains(string(params[i]), "inbox") {
			t.Fatalf("request %s: %v", params[i], err)
		}
	}
	if !strings.Contains(out.stdout.String(), "Reserved 4.32 credits") || !strings.Contains(out.stdout.String(), "Returned 2.88 credits") {
		t.Fatal(out.stdout.String())
	}
	if code := cli.main(t.Context(), []string{"ur", "enclave", "reserve", id.String(), "on"}); code == urExitOk || !strings.Contains(out.stderr.String(), "insufficient_quota") {
		t.Fatalf("unfunded: %d %s", code, out.stderr.String())
	}
}

// A CLI caller can decline an indexer's default, and cannot request a
// launch when the verified price is missing.
func TestUrEnclaveMonthChoice(t *testing.T) {
	cli, out := testUrComputeCli(t, newTestUrComputeStand())
	if value, err := urEnclaveMonthChoice(docopt.Opts{}); err != nil || value != nil {
		t.Fatal("lost default")
	}
	both := docopt.Opts{"--reserve-month": true, "--no-reserve-month": true}
	if _, err := urEnclaveMonthChoice(both); err == nil {
		t.Fatal("accepted both choices")
	}
	choice, err := urEnclaveMonthChoice(docopt.Opts{"--reserve-month": true})
	if err != nil || choice == nil || !*choice {
		t.Fatal("task override")
	}
	if err := urEnclavePrintMonth(cli, choice, false, false, 0); err == nil {
		t.Fatal("missing price")
	}
	if err := urEnclavePrintMonth(cli, choice, false, false, 6_000_000); err != nil {
		t.Fatal(err)
	}
	if err := urEnclavePrintMonth(cli, choice, false, false, 6_000_001); err != nil || !strings.Contains(out.stdout.String(), "reserves $4.32000072 for 30 days") {
		t.Fatalf("fractional quote: %v %s", err, out.stdout.String())
	}
	choice, err = urEnclaveMonthChoice(docopt.Opts{"--no-reserve-month": true})
	if err != nil || choice == nil || *choice {
		t.Fatal("indexer override")
	}
	if err := urEnclavePrintMonth(cli, choice, true, false, 6_000_000); err != nil {
		t.Fatal(err)
	}
	if got := out.stdout.String(); !strings.Contains(got, "reserves $4.32 for 30 days") || !strings.Contains(got, "No month reserved") {
		t.Fatal(got)
	}
}

// A missing or ambiguous release is not confirmation of zero returned.
func TestUrEnclaveReserveRejectsUnconfirmedRelease(t *testing.T) {
	for _, reply := range []string{`null`, `{}`, `{"returned_nano_usd":1,"returned_nano_usd":2}`, `{"returned_nano_usd":0,"unfunded":true}`} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeReserve] = []any{json.RawMessage(reply)}
		cli, out := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "enclave", "reserve", sidecar.NewId().String(), "off"}); code == urExitOk || strings.Contains(out.stdout.String(), "Returned") {
			t.Fatal("printed a release without a verified amount")
		}
	}
}
