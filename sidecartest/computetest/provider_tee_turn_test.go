//go:build sidecar_testhooks && !js

package computetest

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

// A turn that names a model or a text waits for that model's call or one holding the text, and one that names neither
// answers the next call of any (CACHE-7).
func TestFakeTeeTurnWaitsForItsModel(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	instance := world.chutes.Instances(testTeeModelId)[0]
	usage := &FakeInferenceUsage{InputTokens: 10, OutputTokens: 1}
	if err := world.chutes.Script(
		&FakeTeeTurn{ModelId: testTeeSecond, Text: "another model's", Usage: usage},
		&FakeTeeTurn{Match: "another question", Text: "another call's", Usage: usage},
		&FakeTeeTurn{ModelId: testTeeModelId, Match: "a synthetic question", Text: "its own", Usage: usage},
		&FakeTeeTurn{Text: "any model's", Usage: usage},
	); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"its own", "any model's"} {
		listed := world.list(world.chutes, testTeeModelId)[0]
		frame, opener, err := envelope.Seal(instance.PublicKey(), listed.Nonces[0], testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		status, answer, _ := world.invoke(world.chutes, testTeeModelId, listed.InstanceId, listed.Nonces[0], frame)
		if status != http.StatusOK {
			t.Fatalf("answered %d %s", status, answer)
		}
		reader, err := opener.Open(bytes.NewReader(answer))
		if err != nil {
			t.Fatal(err)
		}
		if opened, err := io.ReadAll(reader); err != nil || !bytes.Contains(opened, []byte(want)) {
			t.Fatalf("the call was answered %s, not %q: %v", opened, want, err)
		}
	}
	if world.chutes.Remaining() != 2 {
		t.Fatalf("%d turns wait for the other model and the other call", world.chutes.Remaining())
	}
}
