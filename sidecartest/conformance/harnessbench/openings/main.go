//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// openings: how often a model opens the skills sidecar ships (DESIGN-THIRD-PASS entry 3, §54.4). A model decides for
// itself whether to open a skill. This asks it for things in a person's words, in a harness where the release is
// installed as a person installs it, and counts whether the skill that serves the request was opened.
//
//	openings -check                                   reads the requests and says what is wrong with them
//	openings -pair P -harness PROGRAM -dry-run        says what a pair would cost; calls no model and needs no key
//	openings -pair P -harness PROGRAM -state DIR -scripted       makes every run against a script; costs nothing
//	openings -pair P -harness PROGRAM -state DIR -limit USD -key-file FILE -one first       pays for one run
//	openings -pair P -harness PROGRAM -state DIR -limit USD -key-file FILE       makes the runs that are left
//	openings -state DIR -report                       writes the reports again from the runs that are there
//	openings -pair P -harness PROGRAM -record DIR     records the release for the detector's tests (record.go)
//
// A real run takes its key only from the file or the environment variable its flags name, and never looks for a
// sign-in. The key stays in this process. The harness runs in a sandbox with a home of its own.
//
// DIR/for-writer is for whoever rewrites a description, and holds the rewriting half alone. DIR/judging has the rates.
// The rest of DIR holds the runs' records, those of the judging half too: give nobody more than for-writer.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
)

// Where the requests are, in a checkout.
const requestsFolder = "bench/openings"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if code, other := runOtherSelf(ctx, os.Args); other {
		os.Exit(code)
	}
	if err := runOpenings(ctx, defaultOpeningSettings(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "openings: %v\n", err)
		os.Exit(1)
	}
}

// Runs as ur's stand-in or as the first process of a sandbox, where the program was started by one of those names.
func runOtherSelf(ctx context.Context, words []string) (int, bool) {
	switch filepath.Base(words[0]) {
	case standInName:
		return runStandIn(ctx, words[1:], os.Stdin, os.Stdout), true
	case insideName:
		return runInside(words[1:]), true
	}
	return 0, false
}

// What the command line asks for.
type openingFlags struct {
	requests string
	check    bool
	pair     string
	model    string
	harness  string
	ur       string
	state    string
	limit    float64
	keyFile  string
	keyName  string
	provider string
	dryRun   bool
	one      string
	scripted bool
	again    bool
	report   bool
	record   string
	parallel int
}

// Runs the command line. Only a test gives other settings than the design's.
func runOpenings(ctx context.Context, settings *openingSettings, words []string, out io.Writer) error {
	flags := &openingFlags{}
	set := flag.NewFlagSet("openings", flag.ContinueOnError)
	set.SetOutput(out)
	set.StringVar(&flags.requests, "requests", "", "the folder with rewrite/ and judge/; without it, "+requestsFolder+" of the checkout this runs in")
	set.BoolVar(&flags.check, "check", false, "read the requests, say what is wrong with them, and stop")
	set.StringVar(&flags.pair, "pair", "", "the harness and model to check, by its name in pairs.json")
	set.StringVar(&flags.model, "model", "", "another model for the pair; it needs a price in pairs.json")
	set.StringVar(&flags.harness, "harness", "", "the harness's program; sidecar's own Harness needs none")
	set.StringVar(&flags.ur, "ur", "", "a release's ur, which then installs itself; a person has to start the check. Without it, this checkout's install code runs")
	set.StringVar(&flags.state, "state", "", "the folder that keeps the runs, outside the repository; name it again to go on")
	set.Float64Var(&flags.limit, "limit", 0, "the most this pair may cost in dollars, over every time it is continued")
	set.StringVar(&flags.keyFile, "key-file", "", "a file with the provider's key, which only its owner can read")
	set.StringVar(&flags.keyName, "key-env", "", "the environment variable that holds the provider's key, instead of a file")
	set.StringVar(&flags.provider, "provider", "", "another address for the provider than its own")
	set.BoolVar(&flags.dryRun, "dry-run", false, "say what the pair would cost, calling no model")
	set.StringVar(&flags.one, "one", "", "make one run only: the id of a request of the rewriting half, or first")
	set.BoolVar(&flags.scripted, "scripted", false, "answer with a script in place of a model; costs nothing")
	set.BoolVar(&flags.again, "again", false, "make the finished runs that aren't known once more, and pay for them again")
	set.BoolVar(&flags.report, "report", false, "write the reports from the runs that are there, and stop")
	set.StringVar(&flags.record, "record", "", "write this release's records of scripted runs into a folder, for the detector's tests")
	set.IntVar(&flags.parallel, "parallel", settings.ParallelCount, "how many runs to make at once")
	if err := set.Parse(words); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if 0 < set.NArg() {
		return errors.New("a word on the command line belongs to no flag")
	}
	if flags.parallel < 1 {
		return errors.New("-parallel must be at least 1")
	}
	settings.ParallelCount = flags.parallel
	if flags.requests == "" {
		folder, err := findRequests()
		if err != nil {
			return err
		}
		flags.requests = folder
	}
	requests, problems := loadOpeningRequests(flags.requests, settings)
	for _, half := range requestHalves {
		fmt.Fprintf(out, "%s: %d requests\n", half, len(requests.halfRequests[half]))
	}
	if flags.check {
		problems = append(problems, requests.incomplete(settings)...)
	}
	if 0 < len(problems) {
		return errors.New("the requests need work:\n  " + strings.Join(problems, "\n  "))
	}
	switch {
	case flags.check:
		if err := checkToolAnswers(); err != nil {
			return err
		}
		fmt.Fprintln(out, "the requests are in the format, and complete; the made-up answers of our tools have the forms the release announces")
		return nil
	case flags.report:
		if flags.state == "" {
			return errors.New("name the check's folder with -state")
		}
		return printReports(flags.state, settings, requests, out)
	}
	return runPair(ctx, flags, settings, requests, out)
}

// The requests of the checkout the program runs in.
func findRequests() (string, error) {
	at, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		folder := filepath.Join(at, filepath.FromSlash(requestsFolder))
		if _, err := os.Stat(folder); err == nil {
			return folder, nil
		}
		if filepath.Dir(at) == at {
			return "", errors.New("no " + requestsFolder + " at or above this folder: name the requests' folder with -requests")
		}
		at = filepath.Dir(at)
	}
}

func printReports(state string, settings *openingSettings, requests *openingRequests, out io.Writer) error {
	text, err := writeReports(state, settings, requests)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n%s\nFor whoever rewrites a description: %s\n", text, filepath.Join(state, writerFolder))
	return nil
}

// The address of each harness's provider, the one whose prices pairs.json has for its models.
var harnessProviders = map[string]string{
	harnessClaude:  "https://api.anthropic.com",
	harnessCodex:   "https://api.openai.com",
	harnessSidecar: "https://llm.chutes.ai",
}

// Does what the flags ask of one pair.
func runPair(ctx context.Context, flags *openingFlags, settings *openingSettings, requests *openingRequests, out io.Writer) error {
	pairs, err := loadOpeningPairs()
	if err != nil {
		return err
	}
	if flags.pair == "" {
		var names []string
		for _, pair := range pairs.Pairs {
			names = append(names, pair.Name)
		}
		return errors.New("name a pair with -pair: " + strings.Join(names, ", "))
	}
	pair, price, err := pairs.pair(flags.pair, flags.model)
	if err != nil {
		return err
	}
	paid := !flags.dryRun && !flags.scripted && flags.record == ""
	key := ""
	if paid {
		// everything a real run needs is asked for before anything is made
		if key, err = readKey(flags); err != nil {
			return err
		}
		if flags.limit <= 0 {
			return errors.New("a real run needs the most it may cost: name it in dollars with -limit")
		}
		if problems := requests.incomplete(settings); 0 < len(problems) && flags.one == "" {
			return errors.New("the requests aren't complete:\n  " + strings.Join(problems, "\n  "))
		}
	}
	if err := checkToolAnswers(); err != nil {
		return err
	}
	folder := flags.state
	if folder == "" {
		if !flags.dryRun && flags.record == "" {
			return errors.New("name the folder that keeps the runs with -state")
		}
		if folder, err = os.MkdirTemp("", "openings-"); err != nil {
			return err
		}
		defer os.RemoveAll(folder)
	}
	if folder, err = filepath.Abs(folder); err != nil {
		return err
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	if err := checkOutsideBench(folder); err != nil {
		return err
	}
	prepared, err := os.MkdirTemp(folder, "home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(prepared)
	runner, err := newRunner(ctx, flags, settings, pair, prepared)
	if err != nil {
		return err
	}
	if flags.record != "" {
		if err := recordFixtures(ctx, settings, pair, price, runner, flags.harness, prepared, flags.record, out); err != nil {
			return err
		}
		if pair.Harness == harnessSidecar {
			return recordMcpFixture(ctx, flags.record)
		}
		return nil
	}
	texts := runner.texts()
	fmt.Fprintf(out, "%s: %s with %s\n%d skills are installed %s\n", pair.Name, runner.version(), pair.Model, len(texts), runner.installed())
	var absent []string
	for _, name := range areaSkillNames() {
		if texts[name] == "" {
			absent = append(absent, name)
		}
	}
	if 0 < len(absent) {
		fmt.Fprintf(out, "this install doesn't place %s: their requests aren't run\n", strings.Join(absent, ", "))
	}

	firstByteCount, callMost, err := measureFirstRequest(ctx, settings, pair, price, runner, prepared)
	if err != nil {
		return err
	}
	estimate := settings.estimate(price, requests, firstByteCount, callMost)
	fmt.Fprintf(out, "\nThe estimate, at the prices of %s read on %s (%s):\n%s\n", pair.Model, pairs.Read, price.Source, estimate)
	if flags.dryRun {
		fmt.Fprintln(out, "No model was called, and no key was read.")
		return nil
	}

	address := flags.provider
	if address == "" {
		address = harnessProviders[pair.Harness]
	}
	source := address
	limit := usdOf(flags.limit)
	if flags.scripted {
		scripted, err := newScriptedProvider(rehearse)
		if err != nil {
			return err
		}
		defer scripted.close()
		address, source, key = scripted.base, "scripted", placeholderKey
		limit = usdOf(1_000_000)
	}
	provider, err := newOpeningProvider(address, key)
	if err != nil {
		return err
	}
	check := &openingCheck{
		settings: settings,
		pair:     pair,
		price:    price,
		runner:   runner,
		provider: provider,
		requests: requests,
		folder:   filepath.Join(folder, pair.Name),
		log:      out,
		plan: &checkPlan{
			Pair:      pair,
			Release:   runner.version(),
			Installed: runner.installed(),
			OpensCore: runner.opensCore(),
			Requests:  requests.digest,
			Skills:    skillsDigest(texts),
			Tools:     toolAnswersDigest(),
			RunCount:  settings.RunCount,
			Turns:     settings.TurnCount,
			Prices:    pairs.Read,
			Provider:  source,
		},
	}
	if err := check.open(); err != nil {
		return err
	}
	if check.ledger, err = openMoneyLedger(filepath.Join(check.folder, "ledger.jsonl"), limit); err != nil {
		return err
	}
	defer check.ledger.close()
	if flags.again {
		if err := check.forgetNotKnown(); err != nil {
			return err
		}
	}
	if flags.one != "" {
		return check.runFirst(ctx, flags.one, out)
	}
	runErr := check.run(ctx, nil)
	if err := printReports(folder, settings, requests, out); err != nil {
		return errors.Join(runErr, err)
	}
	return runErr
}

// The harness of the pair, ready to run.
func newRunner(ctx context.Context, flags *openingFlags, settings *openingSettings, pair *openingPair, directory string) (openingRunner, error) {
	if pair.Harness == harnessSidecar {
		return newHarnessRunner(settings, pair)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return newAttachedRunner(ctx, settings, pair, directory, self, flags.harness, flags.ur)
}

// The provider's key, from the one place the flags name. No error here quotes what was read.
func readKey(flags *openingFlags) (string, error) {
	var key string
	switch {
	case flags.keyFile != "" && flags.keyName != "":
		return "", errors.New("name the key's file or its environment variable, not both")
	case flags.keyFile != "":
		info, err := os.Stat(flags.keyFile)
		if err != nil {
			return "", errors.New("the key's file can't be read")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("others can read the key's file: make it its owner's alone (mode 600)")
		}
		data, err := os.ReadFile(flags.keyFile)
		if err != nil {
			return "", errors.New("the key's file can't be read")
		}
		key = strings.TrimSpace(string(data))
	case flags.keyName != "":
		key = strings.TrimSpace(os.Getenv(flags.keyName))
	default:
		return "", errors.New("a real run needs the provider's key: name its file with -key-file, or its environment variable with -key-env. No sign-in of this machine is used")
	}
	if key == "" {
		return "", errors.New("the key is empty")
	}
	if strings.ContainsFunc(key, func(letter rune) bool { return letter <= ' ' || '~' < letter }) {
		return "", errors.New("the key isn't one line of plain letters")
	}
	return key, nil
}

// Makes one run of the rewriting half and says what it cost beside what was estimated for as many turns.
func (self *openingCheck) runFirst(ctx context.Context, id string, out io.Writer) error {
	requests := self.requests.halfRequests[halfRewrite]
	place := slices.IndexFunc(requests, func(request *openingRequest) bool {
		return request.Id == id || id == "first" && request.Kind == kindNeed
	})
	if place < 0 {
		return errors.New("the rewriting half has no request with this id")
	}
	run := &plannedRun{half: halfRewrite, place: place}
	if err := self.run(ctx, []*plannedRun{run}); err != nil {
		return err
	}
	records, err := readRunRecords(self.folder)
	if err != nil {
		return err
	}
	for _, record := range records {
		if record.Half != run.half || record.Place != run.place || record.Repeat != run.repeat {
			continue
		}
		folder := filepath.Dir(self.recordPath(run))
		fmt.Fprintf(out, "\nThe request %s of %s: %q\n", requests[place].Id, requests[place].Skill, requests[place].Request)
		fmt.Fprintf(out, "Opening: %s. The run ended after %d turns", record.opening(), record.Turns)
		if record.Stop != "" {
			fmt.Fprintf(out, " (%s)", record.Stop)
		}
		fmt.Fprintln(out, ".")
		for _, name := range sortedKeys(record.Openings) {
			fmt.Fprintf(out, "  %s: %s\n", name, record.Openings[name])
		}
		if 0 < len(record.Disagreed) {
			fmt.Fprintf(out, "THE RECORD AND THE REQUESTS DISAGREE about %s: look into it before the other runs.\n", strings.Join(record.Disagreed, ", "))
		}
		fmt.Fprintf(out, "Our tools answered %d calls, %d of them with an error", record.Tools.Calls, record.Tools.Errors)
		if 0 < record.Tools.Errors {
			fmt.Fprintf(out, ": %s", record.Tools.failures())
		}
		fmt.Fprintln(out, ".")
		usage := &modelUsage{}
		for _, call := range record.Calls {
			if call.Usage != nil {
				usage.add(call.Usage)
			}
		}
		fmt.Fprintf(out, "Used: %d fresh tokens, %d written to a cache, %d read from one, %d written by the model.\n",
			usage.Input, usage.CacheWrite+usage.CacheWriteLong, usage.CacheRead, usage.Output)
		expected := self.price.cost(self.settings.runUsage(int64(float64(record.FirstBytes)/self.settings.BytesPerToken)+1, record.Turns))
		fmt.Fprintf(out, "Cost: %s. The estimate for %d turns was %s, so the real cost is %.2f times it.\n",
			record.Nano, record.Turns, expected, float64(record.Nano)/float64(max(1, expected)))
		fmt.Fprintf(out, "The harness's own record: %s\n", filepath.Join(folder, "transcript"))
		return nil
	}
	return errors.New("the run wasn't finished")
}

// The script of a rehearsal: it reads a file, then calls one of our tools and opens the first skill whose name has a word
// of the request, or ends.
func rehearse(request *scriptedRequest) *scriptedTurn {
	names := everyToolName(request)
	names = names[:min(1, len(names))]
	switch request.Turn {
	case 0:
		turn := &scriptedTurn{Text: "I'll look around first.", Calls: []*scriptedCall{readFileCall(request.Path, sandboxProject+"/README.md")}}
		if request.Path == pathMessages {
			turn.Calls = append(turn.Calls, loadToolsCall(names))
		}
		return turn
	case 1:
		turn := &scriptedTurn{Calls: ownToolCalls(request, names)}
		for _, name := range sortedKeys(request.Listed) {
			if _, area, found := strings.Cut(name, "-"); found && strings.Contains(strings.ToLower(request.Asked), strings.TrimSuffix(area, "s")) {
				turn.Calls = append(turn.Calls, openSkillCall(request.Path, name))
				break
			}
		}
		return turn
	}
	return &scriptedTurn{Text: "Done."}
}
