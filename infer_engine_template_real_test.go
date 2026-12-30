//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http && !sdk_mobile_bind

package sidecar

// The prompts of testdata/infer/chat_templates.json by LiteRT-LM itself, whose template engine isn't the one that they were
// written with. A template that renders a message in parts is asked for each conversation in both ways, and they read the
// same. It loads a model for its conversations and asks it nothing. It runs where the files are at hand and named.
//
//	UR_TEST_TEMPLATE_FILES  <template>=<model file>, with commas between them
//	UR_TEST_STATE_LIBRARY   LiteRT-LM's library for this computer, as infer_manifest.json pins it

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ebitengine/purego"
)

func TestLocalEngineRealTemplatesPrompt(t *testing.T) {
	files, library := os.Getenv("UR_TEST_TEMPLATE_FILES"), os.Getenv("UR_TEST_STATE_LIBRARY")
	if files == "" || library == "" {
		t.Skip("no model was loaded: UR_TEST_TEMPLATE_FILES and UR_TEST_STATE_LIBRARY name no files")
	}
	templates := testInferReadTemplates(t)
	for _, pair := range strings.Split(files, ",") {
		name, file, _ := strings.Cut(pair, "=")
		template, err := inferEngineTemplates.ReadFile("infer_engine_template/" + name)
		if err != nil {
			t.Fatal(err)
		}
		engine := newTestInferStateEngine(t, file, library, 4096)
		model := engine.host.helper.pools[uint64(engine.handle)].instances[0].model.(*inferEngineLiteRtModel)
		count, parts := 0, 0
		for _, one := range templates.Cases {
			if one.Template != name {
				continue
			}
			system := &inferEngineMessage{}
			if err := json.Unmarshal(one.Messages[0], system); err != nil {
				t.Fatal(err)
			}
			last := len(one.Messages) - 1
			config := &inferEngineConversationConfig{Template: string(template), System: system.Content[0].Text, Tools: templates.Tools, Mode: inferEngineModeTools}
			if 1 < last {
				if config.History, err = json.Marshal(one.Messages[1:last]); err != nil {
					t.Fatal(err)
				}
			}
			conversation, err := model.create(config)
			if err != nil {
				t.Fatalf("%s, %s: %v", name, one.Name, err)
			}
			prompt, err := conversation.render(one.Messages[last])
			conversation.close()
			if err != nil {
				t.Errorf("%s, %s: %v", name, one.Name, err)
				continue
			}
			want := one.Prompt
			if want == "" {
				want = one.Maker
			}
			if prompt != want {
				t.Errorf("%s, %s: the engine writes\n%s\nand not\n%s", name, one.Name, prompt, want)
			}
			count += 1
			if strings.Contains(string(template), "is_appending_to_prefill") {
				if start, rest := testInferTemplateParts(t, model, library, config, one.Messages[last]); start+rest != want {
					t.Errorf("%s, %s: in parts the engine writes\n%s\nand not\n%s", name, one.Name, start+rest, want)
				}
				parts += 1
			}
		}
		if count == 0 {
			t.Errorf("no conversation of %s was compared", name)
		}
		t.Logf("%s: %d conversations compared, %d of them in parts", name, count, parts)
		engine.host.Unload(engine.handle)
	}
}

// What the engine writes for message in a conversation of config's that has read the message's start already, and what it
// had written until there. The library has no word for the second, so it is held to the count of tokens that were read.
func testInferTemplateParts(t *testing.T, model *inferEngineLiteRtModel, library string, config *inferEngineConversationConfig, message json.RawMessage) (string, string) {
	t.Helper()
	handle, err := purego.Dlopen(library, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		t.Fatal(err)
	}
	pending := (func(args uintptr, pending bool) int32)(nil)
	purego.RegisterLibFunc(&pending, handle, "litert_lm_conversation_optional_args_set_has_pending_message")
	turn := &inferEngineMessage{}
	if err := json.Unmarshal(message, turn); err != nil {
		t.Fatal(err)
	}
	conversation, err := model.create(config)
	if err != nil {
		t.Fatal(err)
	}
	defer conversation.close()
	turn.Content = []*inferEngineContentPart{}
	opened, err := json.Marshal(turn)
	if err != nil {
		t.Fatal(err)
	}
	// the message with nothing in it: its start and its end, which the start is cut from
	bare, err := conversation.render(opened)
	if err != nil {
		t.Fatal(err)
	}
	opening, err := model.create(config)
	if err != nil {
		t.Fatal(err)
	}
	defer opening.close()
	// the runner has no word for a message that goes on, so the one for the answer's length stands in for it
	previous := model.api.optionalArgsSetMaxOutput
	model.api.optionalArgsSetMaxOutput = func(args uintptr, _ int32) int32 { return pending(args, true) }
	_, err = opening.send(opened, &inferEngineSendArgs{MaxOutput: 1}, func(chunk *inferEngineChunk) {
		if chunk.Text != "" {
			t.Errorf("a message's start was answered %q", chunk.Text)
		}
	})
	model.api.optionalArgsSetMaxOutput = previous
	if err != nil {
		t.Fatal(err)
	}
	end, err := opening.clone("")
	if err != nil {
		t.Fatal(err)
	}
	defer end.close()
	ending, err := end.render(opened)
	if err != nil {
		t.Fatal(err)
	}
	start, ends := strings.CutSuffix(bare, ending)
	if !ends || opening.tokenCount() == 0 {
		t.Fatalf("after %d tokens a message ends with %q, and whole it is %q", opening.tokenCount(), ending, bare)
	}
	rest, err := opening.render(message)
	if err != nil {
		t.Fatal(err)
	}
	return start, rest
}
