// Not committed: the runner's openings with a real library and a real model that has a running state.

package sidecar

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ebitengine/purego"
)

// This process's memory as Activity Monitor counts it, now and at most so far, in MiB.
func engineForkMemory() (float64, float64) {
	system, err := purego.Dlopen("/usr/lib/libproc.dylib", purego.RTLD_NOW)
	if err != nil {
		return 0, 0
	}
	var usage [64]uint64
	var rusage func(pid int32, flavor int32, out *uint64) int32
	purego.RegisterLibFunc(&rusage, system, "proc_pid_rusage")
	if rusage(int32(os.Getpid()), 4, &usage[0]) != 0 {
		return 0, 0
	}
	return float64(usage[9]) / 1048576, float64(usage[30]) / 1048576
}

func engineForkNumber(name string, otherwise int) int {
	if number, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return number
	}
	return otherwise
}

func TestEngineForkScratch(t *testing.T) {
	library, model := os.Getenv("ENGINE_FORK_LIBRARY"), os.Getenv("ENGINE_FORK_MODEL")
	if library == "" {
		t.Skip("no library")
	}
	names := []string{"Birgit", "Hedda", "Nestor"}
	system := strings.Builder{}
	system.WriteString("You answer questions about a made-up rowing club from this list alone. Birgit has locker 372. Hedda has locker 680. Nestor has locker 365.\nNotes:")
	words := []string{"garden", "letter", "river", "copper", "window", "slow", "carries", "under", "seven", "market", "quiet", "lamp"}
	for i := range engineForkNumber("ENGINE_FORK_WORDS", 500) {
		system.WriteString(" " + words[(i*7+i/12+5)%len(words)])
	}
	temperature := 0.0
	config := &inferEngineConversationConfig{System: system.String(), Mode: inferEngineModePlain, Sampling: &InferSampling{Temperature: &temperature}}
	if name := os.Getenv("ENGINE_FORK_TEMPLATE_FILE"); name != "" {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		config.Template = string(data)
	}
	question := func(name string) json.RawMessage {
		message, err := inferEngineLiteRtUserMessage("Tell a short story about " + name + ", the locker and the river. Name the locker's number.")
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	backend := newInferEngineLiteRt()
	backendName := "cpu"
	if name := os.Getenv("ENGINE_FORK_BACKEND"); name != "" {
		backendName = name
	}
	// what the copies of one opening answer, one after the other, all of them open meanwhile
	answers := func(names ...string) []string {
		models, err := backend.load(&inferEngineLoadParams{Libraries: []*inferEngineFile{{Path: library}}, Model: &inferEngineFile{Path: model}, Settings: &inferEngineLoadSettings{Backend: backendName, MaxTokenCount: int64(engineForkNumber("ENGINE_FORK_TOKENS", 4096)), InstanceCount: 1}})
		if err != nil {
			t.Fatal(err)
		}
		defer models[0].close()
		loaded, _ := engineForkMemory()
		opening, err := models[0].opening(config)
		if err != nil {
			t.Fatal(err)
		}
		defer opening.close()
		start := time.Now()
		if err := opening.read(); err != nil {
			t.Fatal(err)
		}
		kept, _ := engineForkMemory()
		fmt.Printf("the opening was read in %.1f s; memory: loaded %.0f MiB, with the opening %.0f MiB\n", time.Since(start).Seconds(), loaded, kept)
		said := []string{}
		for _, name := range names {
			first, err := opening.first(config, question(name))
			if err != nil {
				t.Fatal(err)
			}
			conversation, err := opening.copy(config)
			if err != nil {
				t.Fatal(err)
			}
			defer conversation.close()
			text, began, start := strings.Builder{}, time.Duration(0), time.Now()
			usage, err := conversation.send(first, &inferEngineSendArgs{MaxOutput: 48}, func(chunk *inferEngineChunk) {
				if began == 0 {
					began = time.Since(start)
				}
				text.WriteString(chunk.Text)
			})
			if err != nil {
				t.Fatal(err)
			}
			now, most := engineForkMemory()
			fmt.Printf("%s: %d tokens in, %d of them reused, the first word after %.2f s, %d tokens in %.2f s more; memory %.0f MiB, %.0f at most: %q\n", name, usage.InputTokens, usage.CachedTokens, began.Seconds(),
				usage.OutputTokens, (time.Since(start) - began).Seconds(), now, most, text.String())
			said = append(said, text.String())
		}
		return said
	}
	together := answers(names...)
	if os.Getenv("ENGINE_FORK_ALONE") == "" {
		return
	}
	alone := []string{}
	for _, name := range names {
		alone = append(alone, answers(name)...)
	}
	for i, name := range names {
		if together[i] != alone[i] {
			t.Errorf("%s, copy %d: another answer than alone", name, i+1)
		}
	}
}
