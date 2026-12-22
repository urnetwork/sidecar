// `ur status`'s inference lines (INFER-M12-06): each hosted network's kept charge mismatches, what was charged against
// what the device counted and the dispute's outcome; a network with none, or whose charge watch does not answer, prints
// nothing.

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusInferPrintsEachMismatch(t *testing.T) {
	first, second, third := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	disputed, refused, searched := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	hosted := []sidecar.DaemonNetwork{{NetworkId: first}, {NetworkId: second}, {NetworkId: third}}
	calls := 0
	reply := sidecar.DaemonInferChargeReplyOf(hosted, func(running *sidecar.Sidecar) ([]*sidecar.InferChargeMismatch, error) {
		calls += 1
		switch calls {
		case 2:
			return nil, errors.New("this leg keeps no charge watch")
		case 3:
			return nil, nil
		}
		return []*sidecar.InferChargeMismatch{
			{
				RequestId: disputed, Name: "engy-glm-5.2-off", Provider: "engy",
				Charged:  sidecar.InferUsage{InputTokens: 1000, OutputTokens: 551},
				Device:   sidecar.InferUsage{InputTokens: 1000, OutputTokens: 500},
				Disputed: true,
			},
			{
				RequestId: refused, Name: "engy-glm-5.2-off", Provider: "engy",
				Charged:      sidecar.InferUsage{InputTokens: 102_001, CachedTokens: 3, OutputTokens: 500},
				Device:       sidecar.InferUsage{InputTokens: 100_000, OutputTokens: 500},
				DisputeError: "compute POST /v1/infer/dispute: 429 rate_limited (dispute_limit)",
			},
			{RequestId: searched, Name: sidecar.WebSearchToolName, Provider: "parallel", ChargedSearches: 1, Disputed: true},
		}, nil
	})
	if len(reply.Networks) != 1 || reply.Networks[0].NetworkId != first || len(reply.Networks[0].Mismatches) != 3 {
		t.Fatalf("the reply: %+v", reply.Networks)
	}
	cli, stdout, _ := newTestUrCli("")
	printUrInferReply(cli, reply)
	text := stdout.String()
	for _, want := range []string{
		"inference:  charge_mismatch on engy-glm-5.2-off, request " + disputed.String() +
			": charged 1000 in, 0 cached, 551 out; this device counted 1000 in, 0 cached, 500 out; disputed: the charge is held for review\n",
		"inference:  charge_mismatch on engy-glm-5.2-off, request " + refused.String() +
			": charged 102001 in, 3 cached, 500 out; this device counted 100000 in, 0 cached, 500 out; not disputed yet: compute POST /v1/infer/dispute: 429 rate_limited (dispute_limit)\n",
		"inference:  charge_mismatch on web_search, request " + searched.String() +
			": 1 charged, none in your records; disputed: the charge is held for review\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Count(text, "\n") != 3 {
		t.Errorf("lines:\n%s", text)
	}
}
