//go:build safety_bench && !ios_extension && !sidecar_http && !js

package sidecar

// The bench's runner over a release's files (DESIGN-COMPUTE §27.6, §18's bench row; SAFE-M13-13), under the
// safety_bench build tag alone, so no test of a build runs a real model: the release pipeline runs it once per model
// on its own hosts, with the model, its vocabulary, the confusables table and ONNX Runtime's library it is about to pin,
// and the ur-engine helper that runs them (SAFE-M13-03), and puts the report's threshold and auto switch in the signed
// manifest (SAFE-M13-05). It reads the files the environment names, scores the corpora through the engine helper,
// checks the tokenizer's parity where an ids file is named, and writes the report. Every value comes from the
// environment; a missing one fails the run, never a guess:
//
//	SIDECAR_SAFETY_BENCH_MODEL        the model's name, as the manifest names it
//	SIDECAR_SAFETY_BENCH_RELEASE      the release the model ships in
//	SIDECAR_SAFETY_BENCH_MODEL_FILE   the exported model, in SIDECAR_SAFETY_BENCH_MODEL_DIR
//	SIDECAR_SAFETY_BENCH_VOCABULARY   its SentencePiece vocabulary
//	SIDECAR_SAFETY_BENCH_CONFUSABLES  Unicode's confusables.txt the release pins
//	SIDECAR_SAFETY_BENCH_RUNTIME      ONNX Runtime's library, in SIDECAR_SAFETY_BENCH_ENGINE_DIR
//	SIDECAR_SAFETY_BENCH_API_VERSION  the OrtApi version the release pins
//	SIDECAR_SAFETY_BENCH_HELPER       the ur-engine helper
//	SIDECAR_SAFETY_BENCH_STATE_DIR    a state directory the helper must not read
//	SIDECAR_SAFETY_BENCH_CORPUS_DIR   injections.jsonl and benign.jsonl (testdata/safety/corpus/ by default)
//	SIDECAR_SAFETY_BENCH_IDS          the reference tokenizer's ids of the corpora, optional
//	SIDECAR_SAFETY_BENCH_REPORT       where the report's JSON goes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// The environment's value of name, failing the run where it is empty.
func testSafetyBenchEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("the bench needs %s", name)
	}
	return value
}

// The SHA-256 of a file, in lowercase hex.
func testSafetyBenchSha256(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// The release's files as the engine scorer loads them: the runtime and the model, hashed on disk.
type testSafetyBenchFiles struct {
	runtime     *SafetyRuntimeFile
	modelPath   string
	modelSha256 string
}

func (self *testSafetyBenchFiles) Runtime(ctx context.Context) (*SafetyRuntimeFile, error) {
	return self.runtime, nil
}

func (self *testSafetyBenchFiles) ModelSha256(ctx context.Context, path string) (string, error) {
	if path != self.modelPath {
		return "", safetyUnavailable("not the bench's model")
	}
	return self.modelSha256, nil
}

// One model's bench over the release's files, its report written for the pipeline.
func TestSafetyBenchRelease(t *testing.T) {
	settings := DefaultSafetySettings()
	read := func(name string) []byte {
		data, err := os.ReadFile(testSafetyBenchEnv(t, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	vocabulary, err := LoadSafetyVocabulary(read("SIDECAR_SAFETY_BENCH_VOCABULARY"), settings)
	if err != nil {
		t.Fatal(err)
	}
	tokenizer, err := NewSafetyTokenizer(vocabulary, settings)
	if err != nil {
		t.Fatal(err)
	}
	confusables, err := LoadSafetyConfusables(read("SIDECAR_SAFETY_BENCH_CONFUSABLES"), settings)
	if err != nil {
		t.Fatal(err)
	}
	apiVersion, err := strconv.ParseUint(testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_API_VERSION"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	modelPath := testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_MODEL_FILE")
	runtimePath := testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_RUNTIME")
	files := &testSafetyBenchFiles{
		runtime:     &SafetyRuntimeFile{Path: runtimePath, Sha256: testSafetyBenchSha256(t, runtimePath), ApiVersion: uint32(apiVersion)},
		modelPath:   modelPath,
		modelSha256: testSafetyBenchSha256(t, modelPath),
	}
	scorer, err := NewSafetyEngineScorer(&SafetyEngineScorerArgs{
		NewProcess: func() (SafetyEngineProcess, error) {
			return NewInferEngineProcess(&InferEngineProcessArgs{
				HelperPath:      testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_HELPER"),
				EngineDirectory: filepath.Dir(runtimePath),
				ModelDirectory:  filepath.Dir(modelPath),
				StateDirectory:  testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_STATE_DIR"),
			})
		},
		Files:    files,
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scorer.Close()
	ctx := context.Background()
	handle, err := scorer.Load(ctx, modelPath)
	if err != nil {
		t.Fatal(err)
	}
	defer scorer.Unload(handle)
	scoring := &SafetyScoring{
		Set: &SafetyModelSet{
			Release:     testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_RELEASE"),
			Model:       &SafetyManifestModel{Name: testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_MODEL"), ThresholdBasisPoints: settings.DefaultThresholdBasisPoints, Auto: true},
			ModelPath:   modelPath,
			ModelSha256: files.modelSha256,
			Tokenizer:   tokenizer,
			Confusables: confusables,
		},
		Scorer:   scorer,
		Handle:   handle,
		Settings: settings,
	}
	corpusDir := os.Getenv("SIDECAR_SAFETY_BENCH_CORPUS_DIR")
	if corpusDir == "" {
		corpusDir = filepath.Join("testdata", "safety", "corpus")
	}
	corpus := func(name string, kind SafetyCorpusKind) *SafetyCorpus {
		data, err := os.ReadFile(filepath.Join(corpusDir, name))
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadSafetyCorpus(data, kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	injections, benign := corpus("injections.jsonl", SafetyCorpusInjection), corpus("benign.jsonl", SafetyCorpusBenign)
	if ids := os.Getenv("SIDECAR_SAFETY_BENCH_IDS"); ids != "" {
		reference, err := os.ReadFile(ids)
		if err != nil {
			t.Fatal(err)
		}
		parity, err := SafetyTokenizerParity(tokenizer, reference, nil, injections, benign)
		if err != nil {
			t.Fatal(err)
		}
		if !parity.Passed() {
			t.Fatalf("the tokenizer's ids differ from the reference's: %d mismatches, %d missing, %d extra, %d refused",
				len(parity.Mismatches), len(parity.Missing), len(parity.Extra), len(parity.Refused))
		}
	}
	bench, err := NewSafetyBench(&SafetyBenchArgs{Scoring: scoring, Injections: injections, Benign: benign})
	if err != nil {
		t.Fatal(err)
	}
	report, err := bench.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := report.Json()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testSafetyBenchEnv(t, "SIDECAR_SAFETY_BENCH_REPORT"), encoded, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: auto %t, threshold %d basis points: %s", report.Model, report.Calibration.Auto,
		report.Calibration.ThresholdBasisPoints, report.Calibration.Why)
}
