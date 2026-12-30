// enginecheck answers one question about the computer it runs on: does the release's local engine run a model here, and how
// fast. It is for the machines that no build host has, a Mac with an Intel processor and Windows on ARM among them. The
// scripts that start it are build/all/ur/macos/engine-check.zsh and build/all/ur/windows/engine-check.ps1.
//
//	enginecheck -engine <ur-engine> [-model gemma-4-e2b] [-from <folder>] [-files <folder>] [-out <file>] [-env NAME=VALUE]... [-keep]
//
// It goes the way that ur and the apps go: this build's own manifest, the catalog that says whether the device has the
// memory and the speed, the pull that holds each file to its SHA-256, and ur-engine in the confinement it ships with. So a
// yes says that all of it works here. The one difference is where the model comes from: ur takes it from the api, and this
// from the publisher's address in the manifest, or from -from, a folder that holds the same files by their own names. The
// same pins check it. It signs in nowhere and sends nothing of the computer's.
//
// The first line of <file> is yes or no and why; what was measured follows. The files lie in a folder of their own beside
// ur's (engine-check) and go away at the end, without -keep. With -files they stay in the folder it names, for the tests that
// ask the model something (bench/session/prepare.sh), which ur-engine must then be allowed to read.
//
// exit: 0 yes; 1 no; 64 usage
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/urnetwork/sidecar"
)

// The instance whose folders the check uses, which no person's ur has.
const checkInstanceName = "engine-check"

// In the state folder, which the engine must not be able to read, so that a folder of somebody's own is never deleted.
const checkMarkName = "made-by-enginecheck"

// Every step but the download, which takes as long as the line does.
const checkAnswerTimeout = 20 * time.Minute

const (
	checkQuestion     = "What is the capital of France? Answer in one short sentence."
	checkAnswer       = "Paris"
	checkSpeedRequest = "Write a long text about the history of Paris."
	checkSpeedTokens  = 128
)

type checkOptions struct {
	enginePath string
	model      string
	fromFolder string
	// where the files stay, "" for a folder of the check's own
	filesFolder string
	helperEnv   []string
	keep        bool
	// where the engine's log and the progress go
	log io.Writer
}

// What was found, in the order it was.
type checkReport struct {
	// "" for yes
	why   string
	lines []string
}

func (self *checkReport) add(name string, format string, a ...any) {
	self.lines = append(self.lines, name+": "+fmt.Sprintf(format, a...))
}

// The report as a file: yes or no first.
func (self *checkReport) String() string {
	first := "yes"
	if self.why != "" {
		first = "no: " + strings.Join(strings.Fields(self.why), " ")
	}
	return strings.Join(append([]string{first}, self.lines...), "\n") + "\n"
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	options := &checkOptions{log: stderr}
	flags := flag.NewFlagSet("enginecheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.enginePath, "engine", "", "the built ur-engine")
	flags.StringVar(&options.model, "model", "gemma-4-e2b", "the model, by its name in the manifest")
	flags.StringVar(&options.fromFolder, "from", "", "a folder with the engine's archive and the model's file, in place of the publishers")
	flags.StringVar(&options.filesFolder, "files", "", "a folder where the downloaded files stay")
	flags.BoolVar(&options.keep, "keep", false, "leave the downloaded files")
	flags.Func("env", "NAME=VALUE for ur-engine's environment, which is empty otherwise", func(value string) error {
		if !strings.Contains(value, "=") {
			return errors.New("not NAME=VALUE")
		}
		options.helperEnv = append(options.helperEnv, value)
		return nil
	})
	outPath := flags.String("out", "", "the file for the result")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || options.enginePath == "" {
		if err == nil {
			flags.Usage()
		}
		return 64
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report := &checkReport{}
	if err := check(ctx, options, report); err != nil {
		report.why = err.Error()
	}
	fmt.Fprint(stdout, report.String())
	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(report.String()), 0o644); err != nil {
			fmt.Fprintf(stderr, "enginecheck: %s\n", err)
			return 1
		}
	}
	if report.why != "" {
		return 1
	}
	return 0
}

// The whole check. An error is a no, and says why.
func check(ctx context.Context, options *checkOptions, report *checkReport) error {
	report.add("platform", "%s/%s", runtime.GOOS, runtime.GOARCH)
	report.add("processors", "%d%s", runtime.NumCPU(), checkInstructions())
	for _, entry := range options.helperEnv {
		report.add("engine environment", "%s", entry)
	}
	enginePath, err := filepath.Abs(options.enginePath)
	if err != nil {
		return err
	}
	settings := sidecar.DefaultInferSettings()
	manifest, err := sidecar.InferReleaseManifest(settings)
	if err != nil {
		return err
	}
	stateDirectory, files, err := makeCheckFolders()
	if err != nil {
		return err
	}
	if options.filesFolder != "" {
		if files, err = filepath.Abs(options.filesFolder); err != nil {
			return err
		}
		if err := os.MkdirAll(files, 0o755); err != nil {
			return err
		}
	}
	defer func() {
		os.RemoveAll(stateDirectory)
		if !options.keep && options.filesFolder == "" {
			os.RemoveAll(files)
		}
	}()

	var process *sidecar.InferEngineProcess
	pull, err := sidecar.NewInferPull(&sidecar.InferPullArgs{
		ApiUrl:          checkApiUrl,
		Transport:       newCheckTransport(manifest, settings.ModelChunkByteCount, options.fromFolder),
		ModelDirectory:  sidecar.InferModelDirectory(files),
		EngineDirectory: sidecar.InferEngineDirectory(files),
		Manifest:        manifest,
		Device: func(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) {
			return process.Capabilities(ctx)
		},
		Settings: settings,
		Log:      checkLog{Logger: sidecar.NewNoopLogger(), out: options.log},
	})
	if err != nil {
		return err
	}
	process, err = sidecar.NewInferEngineProcess(&sidecar.InferEngineProcessArgs{
		HelperPath:      enginePath,
		HelperEnv:       options.helperEnv,
		EngineDirectory: sidecar.InferEngineDirectory(files),
		ModelDirectory:  sidecar.InferModelDirectory(files),
		StateDirectory:  stateDirectory,
		Models:          pull,
		Manifest:        manifest,
		Settings:        settings,
		Log:             checkLog{Logger: sidecar.NewNoopLogger(), out: options.log},
	})
	if err != nil {
		return err
	}
	defer process.Close()

	// ur-engine starts, confined, before anything is downloaded
	process.TryOnce(ctx)
	device, err := process.Capabilities(ctx)
	if err != nil {
		return err
	}
	report.add("confined", "yes")
	report.add("memory", "%d MB", device.MemoryByteCount/1000/1000)
	report.add("memory read", "%d MB a second", device.MemoryBytesPerSecond/1000/1000)
	model, engine := manifest.Model(options.model), manifest.Engine(device.Platform)
	if model == nil {
		return fmt.Errorf("the release has no model %q", options.model)
	}
	if engine != nil {
		for _, library := range engine.Libraries {
			report.add("engine", "LiteRT-LM %s, %s, SHA-256 %s", engine.Version, library.Name, library.Sha256)
		}
	}
	report.add("model", "%s, SHA-256 %s", options.model, model.Files[0].Sha256)
	if 0 < model.DecodeByteCount {
		report.add("most this memory allows", "%.1f tokens a second; below %g the model is not offered",
			float64(device.MemoryBytesPerSecond)/float64(model.DecodeByteCount), settings.EngineMinDecodeTokensPerSecond)
	}
	catalog, err := sidecar.NewInferLocalCatalog(manifest, device, settings)
	if err != nil {
		return err
	}
	name := "local-" + options.model
	resolution, err := catalog.Resolve(name, "")
	if err != nil {
		if reason := catalog.LocalUnavailable(); reason != "" {
			return errors.New(reason)
		}
		return err
	}
	if err := pull.Pull(ctx, name, checkProgress(options.log)); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, checkAnswerTimeout)
	defer cancel()
	answer, err := checkGenerate(ctx, process, resolution, checkQuestion, 64)
	if err != nil {
		return err
	}
	report.add("load and first word", "%.1f s", answer.firstText.Seconds())
	report.add("answer", "%q", answer.text)
	if !strings.Contains(answer.text, checkAnswer) {
		return fmt.Errorf("the model's answer does not name %s", checkAnswer)
	}
	answer, err = checkGenerate(ctx, process, resolution, checkSpeedRequest, checkSpeedTokens)
	if err != nil {
		return err
	}
	report.add("speed", "%.1f tokens a second, over %d tokens", answer.tokensPerSecond(), answer.tokenCount)
	return nil
}

// What this processor offers of what the engine chooses its code by, on x86-64 alone.
func checkInstructions() string {
	if runtime.GOARCH != "amd64" {
		return ""
	}
	has := func(name string, is bool) string {
		if is {
			return ", " + name
		}
		return ", no " + name
	}
	return has("AVX", cpu.X86.HasAVX) + has("AVX2", cpu.X86.HasAVX2) + has("FMA", cpu.X86.HasFMA) + has("AVX-512", cpu.X86.HasAVX512F)
}

// The check's state folder and the folder of its files, both of its own.
func makeCheckFolders() (string, string, error) {
	stateDirectory, err := sidecar.SidecarStateDirectory(checkInstanceName)
	if err != nil {
		return "", "", err
	}
	mark := filepath.Join(stateDirectory, checkMarkName)
	if _, err := os.Stat(stateDirectory); err == nil {
		if _, err := os.Stat(mark); err != nil {
			return "", "", fmt.Errorf("%s is there and is not this check's", stateDirectory)
		}
	}
	if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(mark, nil, 0o600); err != nil {
		return "", "", err
	}
	return stateDirectory, sidecar.InferDesktopLocalDirectory(stateDirectory), nil
}

// Says how far a pull is, at each tenth of a file.
func checkProgress(out io.Writer) func(*sidecar.InferPullProgress) {
	file, tenth := "", int64(-1)
	return func(progress *sidecar.InferPullProgress) {
		now := 10 * progress.DoneByteCount / max(progress.ByteCount, 1)
		if progress.File == file && now == tenth {
			return
		}
		file, tenth = progress.File, now
		fmt.Fprintf(out, "%s: %d of %d MB\n", file, progress.DoneByteCount/1000/1000, progress.ByteCount/1000/1000)
	}
}

// One answer and its times.
type checkGenerated struct {
	text       string
	tokenCount uint64
	// from the request to the first word, and from there to the last
	firstText time.Duration
	restText  time.Duration
}

func (self *checkGenerated) tokensPerSecond() float64 {
	if self.tokenCount < 2 || self.restText <= 0 {
		return 0
	}
	return float64(self.tokenCount-1) / self.restText.Seconds()
}

func checkGenerate(ctx context.Context, engine sidecar.InferLocalEngine, resolution *sidecar.InferCatalogResolution, text string, maxOutput int) (*checkGenerated, error) {
	answer := &checkGenerated{}
	var failure error
	begin := time.Now()
	err := engine.Generate(ctx, &sidecar.InferCall{
		Request: &sidecar.InferRequest{
			Model:     resolution.Name,
			Messages:  []*sidecar.InferMessage{{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}}},
			MaxOutput: maxOutput,
		},
		Entry:  resolution.Entry,
		Effort: resolution.Effort,
		Name:   resolution.Name,
	}, func(event *sidecar.InferEvent) {
		switch event.Kind {
		case sidecar.InferEventText:
			since := time.Since(begin)
			if answer.text == "" {
				answer.firstText = since
			}
			answer.text += event.Text
			answer.restText = since - answer.firstText
		case sidecar.InferEventUsage:
			answer.tokenCount = event.Usage.OutputTokens
		case sidecar.InferEventError:
			failure = event.Error
		}
	})
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return nil, failure
	}
	if answer.text == "" {
		return nil, errors.New("the model answered nothing")
	}
	return answer, nil
}

// The engine's log on the check's own output.
type checkLog struct {
	sidecar.Logger
	out io.Writer
}

func (self checkLog) Infof(format string, args ...any) { self.say(format, args...) }

func (self checkLog) Warningf(format string, args ...any) { self.say(format, args...) }

func (self checkLog) Errorf(format string, args ...any) { self.say(format, args...) }

func (self checkLog) say(format string, args ...any) {
	fmt.Fprintln(self.out, strings.TrimRight(fmt.Sprintf(format, args...), "\n"))
}

var _ http.RoundTripper = (*checkTransport)(nil)
