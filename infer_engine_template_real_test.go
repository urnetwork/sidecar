//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http && !sdk_mobile_bind

package sidecar

// The prompts of testdata/infer/chat_templates.json by LiteRT-LM itself, whose template engine isn't the one that they were
// written with. It loads a model for its conversations and asks it nothing. It runs where the files are at hand and named.
//
//	UR_TEST_TEMPLATE_FILES  <template>=<model file>, with commas between them
//	UR_TEST_STATE_LIBRARY   LiteRT-LM's library for this computer, as infer_manifest.json pins it

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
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
		count := 0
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
		}
		if count == 0 {
			t.Errorf("no conversation of %s was compared", name)
		}
		t.Logf("%s: %d conversations compared", name, count)
		engine.host.Unload(engine.handle)
	}
}
