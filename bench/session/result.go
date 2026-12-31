package session

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
)

// One run of a scenario, a line of a results file.
type Result struct {
	Scenario string `json:"scenario"`
	// Of the scenario's file, the text, the model's file and the engine's library: SHA-256, in hex.
	ScenarioSha256 string `json:"scenario_sha256"`
	TextSha256     string `json:"text_sha256"`
	ModelSha256    string `json:"model_sha256"`
	EngineSha256   string `json:"engine_sha256"`
	// Of the test program and ur-engine together. A tool that changed makes earlier results another build's.
	BuildSha256 string `json:"build_sha256"`
	// What was changed of the release for the run, such as the agent's tools; "" for nothing.
	Given string `json:"given,omitempty"`
	Model string `json:"model"`
	// From 1.
	Iteration int  `json:"iteration"`
	Passed    bool `json:"passed"`
	// The network, the Harness or the engine failed, and not the model. Such a run is neither passed nor failed, and is made
	// again.
	Broken bool `json:"broken,omitempty"`
	// Why it didn't pass, or what broke.
	Why string `json:"why,omitempty"`
	// How it ended: rested, or the cap that ended it: turns, tokens or time. A run that time ended is broken, since the
	// computer was too busy for it. "" for one that broke otherwise.
	Ended string `json:"ended,omitempty"`
	Turns int    `json:"turns"`
	// The calls of each tool.
	Tools map[string]int `json:"tools,omitempty"`
	// The calls that were refused or failed, by the tool and the first line of what it said: "find: Path not found: src".
	Refused map[string]int `json:"refused,omitempty"`
	// Of what the model reads before the person's first word: the system text without its salt, and the tools. "" where no
	// call was made.
	PromptSha256 string `json:"prompt_sha256,omitempty"`
	// What the run did, as its person sees it, as it stood at the end (sidecar's AgentWorkCounts): the files that it read and
	// wrote, its calls and its approvals. None for one that broke. The model reads none of it
	Counts json.RawMessage `json:"counts,omitempty"`
	// From the prompt to its end, and the network's making before it.
	Seconds      float64 `json:"seconds"`
	SetupSeconds float64 `json:"setup_seconds"`
	// Of all the model's calls together: what they read, what of it the engine still held, and what they wrote.
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	// The largest call.
	MostTokens uint64 `json:"most_tokens"`
	// The file with the run's requests and events, beside the results.
	Transcript string `json:"transcript,omitempty"`
	// The end of the run, RFC 3339.
	Time string `json:"time"`
}

// What makes two runs the same trial.
func (self *Result) key() string {
	return strings.Join([]string{self.Scenario, self.ScenarioSha256, self.TextSha256, self.ModelSha256, self.EngineSha256, self.BuildSha256, self.Given, fmt.Sprint(self.Iteration)}, " ")
}

// Whether results hold a run of wanted's trial that wasn't broken.
func Made(results []*Result, wanted *Result) bool {
	return slices.ContainsFunc(results, func(result *Result) bool { return !result.Broken && result.key() == wanted.key() })
}

// The results in a file, none where there is no file. A line that a stop cut short is left out.
func ReadResults(name string) ([]*Result, error) {
	file, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	results := []*Result{}
	reader := bufio.NewReader(file)
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return results, nil
		}
		if err != nil {
			return nil, err
		}
		result := &Result{}
		if err := json.Unmarshal(line, result); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		results = append(results, result)
	}
}

// Adds a line to the file, on the disk before it returns.
func AppendResult(name string, result *Result) error {
	line, err := json.Marshal(result)
	if err != nil {
		return err
	}
	held, err := os.ReadFile(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	// without the line that a stop cut short
	if whole := int64(bytes.LastIndexByte(held, '\n') + 1); whole < int64(len(held)) {
		if err := file.Truncate(whole); err != nil {
			return err
		}
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		return err
	}
	return file.Sync()
}

func median[T int | uint64 | float64](values []T) T {
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	return values[len(values)/2]
}

// Prints one table for each model, text and build: a line a scenario with how many runs passed, how many broke, the
// medians, how many calls were refused in all, and why the others failed. Under it the refusals, the most frequent first.
func Summarize(results []*Result, out io.Writer) {
	groups := map[string][]*Result{}
	order := []string{}
	for _, result := range results {
		name := fmt.Sprintf("%s, text %.12s, build %.12s", result.Model, result.TextSha256, result.BuildSha256)
		if result.Given != "" {
			name += ", " + result.Given
		}
		if groups[name] == nil {
			order = append(order, name)
		}
		groups[name] = append(groups[name], result)
	}
	for _, name := range order {
		scenarios := map[string][]*Result{}
		for _, result := range groups[name] {
			scenarios[result.Scenario] = append(scenarios[result.Scenario], result)
		}
		fmt.Fprintf(out, "%s\n", name)
		table := tabwriter.NewWriter(out, 0, 1, 2, ' ', 0)
		fmt.Fprintln(table, "scenario\tpassed\tbroken\tseconds\tturns\tread\theld\twrote\trefused\twhy not")
		passed, whole := 0, 0
		refusals := map[string]int{}
		for _, scenario := range slices.Sorted(maps.Keys(scenarios)) {
			broken, count, passes, refused := 0, 0, 0, 0
			seconds, turns, read, held, wrote, whys := []float64{}, []int{}, []uint64{}, []uint64{}, []uint64{}, map[string]int{}
			for _, result := range scenarios[scenario] {
				if result.Broken {
					broken += 1
					continue
				}
				count += 1
				if result.Passed {
					passes += 1
				} else {
					whys[result.Why] += 1
				}
				seconds, turns = append(seconds, result.Seconds), append(turns, result.Turns)
				read, held, wrote = append(read, result.InputTokens), append(held, result.CachedTokens), append(wrote, result.OutputTokens)
				for refusal, times := range result.Refused {
					refusals[refusal] += times
					refused += times
				}
			}
			reasons := []string{}
			for _, why := range slices.SortedFunc(maps.Keys(whys), func(a string, b string) int { return whys[b] - whys[a] }) {
				reasons = append(reasons, fmt.Sprintf("%d %s", whys[why], why))
			}
			fmt.Fprintf(table, "%s\t%d of %d\t%d\t%.0f\t%d\t%d\t%d\t%d\t%d\t%s\n", scenario, passes, count, broken, median(seconds), median(turns),
				median(read), median(held), median(wrote), refused, strings.Join(reasons, "; "))
			passed, whole = passed+passes, whole+count
		}
		table.Flush()
		fmt.Fprintf(out, "%d of %d passed\n", passed, whole)
		for _, refusal := range slices.SortedFunc(maps.Keys(refusals), func(a string, b string) int {
			return cmp.Or(refusals[b]-refusals[a], strings.Compare(a, b))
		}) {
			fmt.Fprintf(out, "%4d refused  %s\n", refusals[refusal], refusal)
		}
		fmt.Fprintln(out)
	}
}
