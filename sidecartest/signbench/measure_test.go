// Measures the Go standard library's signature operations for owner decision 821. The input and
// seeds are synthetic. None of this package distributes keys, parses Signed, or changes trust.
package signbench

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	signBenchReportPrefix = "SIGNBENCH "
	signBenchEnabled      = "SIDECAR_SIGNBENCH"
	ed25519SeedInfo       = "urnetwork-sidecar-v1/sig-ed25519"
	mldsa65SeedInfo       = "urnetwork-sidecar-v1/sig-mldsa65"
)

// Counts for a reproducible run. The owner has yet to settle the performance limits.
type measurementSettings struct {
	BodyByteCount    int `json:"body_bytes"`
	WarmupCount      int `json:"warmups"`
	SampleCount      int `json:"timing_samples"`
	HeapSampleCount  int `json:"heap_samples"`
	RetainedKeyCount int `json:"retained_key_cohort"`
}

// Uses the same body and sample counts in the standalone and forwarding-cell observations.
func defaultMeasurementSettings() measurementSettings {
	return measurementSettings{
		BodyByteCount:    256,
		WarmupCount:      12,
		SampleCount:      200,
		HeapSampleCount:  5,
		RetainedKeyCount: 32,
	}
}

// What actually ran. A runner may supply a more specific leg name, for example iOS simulator.
type measurementTarget struct {
	GoVersion  string            `json:"go_version"`
	Goos       string            `json:"goos"`
	Goarch     string            `json:"goarch"`
	NumCpu     int               `json:"num_cpu"`
	Gomaxprocs int               `json:"gomaxprocs"`
	Leg        string            `json:"leg,omitempty"`
	Runtime    string            `json:"runtime"`
	UserAgent  string            `json:"user_agent,omitempty"`
	BuildTags  []string          `json:"build_tags"`
	Build      map[string]string `json:"build,omitempty"`
}

// One operation's unrounded timing and process counter readings. Heap peaks are sampled separately
// from latency, with automatic GC disabled for each single operation.
type operationReading struct {
	Name               string  `json:"operation"`
	P50Ns              int64   `json:"p50_ns"`
	P99Ns              int64   `json:"p99_ns"`
	SamplesNs          []int64 `json:"samples_ns"`
	ZeroTimingSamples  int     `json:"zero_timing_samples"`
	Mallocs            uint64  `json:"mallocs_over_allocation_samples"`
	AllocatedBytes     uint64  `json:"bytes_allocated_over_allocation_samples"`
	AllocsPerOp        float64 `json:"allocs_per_op"`
	BytesPerOp         float64 `json:"allocated_bytes_per_op"`
	PeakHeapAllocBytes uint64  `json:"peak_sampled_heap_alloc_bytes"`
	PeakExtraHeapBytes uint64  `json:"peak_sampled_extra_heap_bytes"`
	PeakExtraStack     uint64  `json:"peak_sampled_extra_stack_inuse_bytes"`
	HeapSamplesWithGc  int     `json:"heap_samples_with_gc"`
}

// Net live Go heap after a forced collection, with a cohort of distinct keys kept live.
type retainedKeyReading struct {
	Algorithm      string `json:"algorithm"`
	BeforeHeap     uint64 `json:"before_heap_alloc_bytes"`
	AfterHeap      uint64 `json:"after_heap_alloc_bytes"`
	TotalLiveDelta int64  `json:"retained_heap_delta_bytes"`
}

// An independent round of the measurement. Wire lengths describe the algorithms, not a new codec.
type measurementReport struct {
	Target                    measurementTarget    `json:"target"`
	Settings                  measurementSettings  `json:"settings"`
	Round                     int                  `json:"round"`
	Algorithms                []string             `json:"algorithms"`
	MldsaContext              string               `json:"mldsa_context"`
	Ed25519PublicKeyBytes     int                  `json:"ed25519_public_key_bytes"`
	Mldsa65PublicKeyBytes     int                  `json:"mldsa65_public_key_bytes"`
	Ed25519SignatureBytes     int                  `json:"ed25519_signature_bytes"`
	Mldsa65SignatureBytes     int                  `json:"mldsa65_signature_bytes"`
	MldsaPrivateObjectBytes   uintptr              `json:"mldsa_private_object_bytes"`
	HelloDoubleChecks         int                  `json:"hello_double_checks"`
	HelloPrimitiveChecks      int                  `json:"hello_primitive_checks"`
	Operations                []operationReading   `json:"operations"`
	RetainedPrivateKeyCohorts []retainedKeyReading `json:"retained_private_key_cohorts"`
}

// The two halves, with the §6.9 seed domains.
type benchPrivateKeys struct {
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
}

var benchMldsaOptions = mldsa.Options{Context: "urnetwork-sidecar-v1/double"}
var benchBuildTags []string

// Expands two independently derived synthetic seeds.
func newBenchPrivateKeys(seed []byte) (benchPrivateKeys, error) {
	edSeed, err := hkdf.Key(sha256.New, seed, nil, ed25519SeedInfo, ed25519.SeedSize)
	if err != nil {
		return benchPrivateKeys{}, err
	}
	mlSeed, err := hkdf.Key(sha256.New, seed, nil, mldsa65SeedInfo, mldsa.PrivateKeySize)
	if err != nil {
		return benchPrivateKeys{}, err
	}
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return benchPrivateKeys{}, err
	}
	return benchPrivateKeys{ed25519: ed25519.NewKeyFromSeed(edSeed), mldsa: mlKey}, nil
}

// Sign is the hedged ML-DSA API, which uses the package's system randomness.
func (self benchPrivateKeys) sign(message []byte) ([]byte, error) {
	edSignature := ed25519.Sign(self.ed25519, message)
	mlSignature, err := self.mldsa.Sign(nil, message, &benchMldsaOptions)
	if err != nil {
		return nil, err
	}
	return append(edSignature, mlSignature...), nil
}

// A failed synthetic signature is a fixture error, not a timing observation.
func verifyEd25519(key ed25519.PublicKey, message, signature []byte) error {
	if !ed25519.Verify(key, message, signature) {
		return errors.New("synthetic Ed25519 signature did not verify")
	}
	return nil
}

// The timed key is already parsed. This measures both signature checks over the same message.
func verifyPair(edKey ed25519.PublicKey, mlKey *mldsa.PublicKey, message, signature []byte) error {
	if len(signature) != ed25519.SignatureSize+mldsa.MLDSA65SignatureSize {
		return errors.New("unexpected synthetic double signature length")
	}
	if err := verifyEd25519(edKey, message, signature[:ed25519.SignatureSize]); err != nil {
		return err
	}
	return mldsa.Verify(mlKey, message, signature[ed25519.SignatureSize:], &benchMldsaOptions)
}

// Distinct reproducible inputs that have no relationship to an installed key.
func benchSeed(index int) [sha256.Size]byte {
	var number [8]byte
	binary.LittleEndian.PutUint64(number[:], uint64(index))
	return sha256.Sum256(number[:])
}

// The two received Hello statements have distinct preimages and signatures.
type signedFixture struct {
	message   []byte
	signature []byte
}

// A repeatable operation on prepared inputs.
type measuredOperation struct {
	name string
	run  func() error
}

// Prepare the steady-state operations and one synthetic Hello. Type 0x1A03 is the proposed session
// proof from §6.11. The benchmark constructs its preimage only.
func benchOperations(t *testing.T, bodyByteCount int) ([]measuredOperation, int) {
	t.Helper()
	seed := benchSeed(0)
	immutableKeys, err := newBenchPrivateKeys(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	edPublic := immutableKeys.ed25519.Public().(ed25519.PublicKey)
	mlPublic := immutableKeys.mldsa.PublicKey()
	body := make([]byte, bodyByteCount)
	for index := range body {
		body[index] = byte(index)
	}
	message := bridge.SignedBytes("binding-identity", bridge.SignedType_SIGNED_SIDECAR_BINDING, body)
	signature, err := immutableKeys.sign(message)
	if err != nil {
		t.Fatal(err)
	}
	proof := bridge.SignedBytes("session-proof", bridge.SignedType(0x1a03), body)
	proofSignature, err := immutableKeys.sign(proof)
	if err != nil {
		t.Fatal(err)
	}
	hello := []signedFixture{{message: message, signature: signature}, {message: proof, signature: proofSignature}}

	// The latest outputs escape the operation just as they do when the caller uses a key or signature.
	var edKey ed25519.PrivateKey
	var mlKey *mldsa.PrivateKey
	var pair benchPrivateKeys
	var lastSignature []byte
	return []measuredOperation{
		{"ed25519.key_from_seed", func() error {
			edKey = ed25519.NewKeyFromSeed(seed[:])
			runtime.KeepAlive(edKey)
			return nil
		}},
		{"mldsa65.key_from_seed", func() error {
			var err error
			mlKey, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
			runtime.KeepAlive(mlKey)
			return err
		}},
		{"double.key_from_seed", func() error {
			var err error
			pair, err = newBenchPrivateKeys(seed[:])
			runtime.KeepAlive(pair)
			return err
		}},
		{"ed25519.sign", func() error {
			lastSignature = ed25519.Sign(immutableKeys.ed25519, message)
			runtime.KeepAlive(lastSignature)
			return nil
		}},
		{"mldsa65.sign", func() error {
			var err error
			lastSignature, err = immutableKeys.mldsa.Sign(nil, message, &benchMldsaOptions)
			runtime.KeepAlive(lastSignature)
			return err
		}},
		{"double.sign", func() error {
			var err error
			lastSignature, err = immutableKeys.sign(message)
			runtime.KeepAlive(lastSignature)
			return err
		}},
		{"ed25519.verify", func() error {
			return verifyEd25519(edPublic, message, signature[:ed25519.SignatureSize])
		}},
		{"mldsa65.verify", func() error {
			return mldsa.Verify(mlPublic, message, signature[ed25519.SignatureSize:], &benchMldsaOptions)
		}},
		{"double.verify", func() error {
			return verifyPair(edPublic, mlPublic, message, signature)
		}},
		{"hello.verify_two_double_signatures", func() error {
			for _, statement := range hello {
				if err := verifyPair(edPublic, mlPublic, statement.message, statement.signature); err != nil {
					return err
				}
			}
			return nil
		}},
	}, len(hello)
}

// Time individual calls with normal GC settings. A second pass reads allocation counters, and a
// third samples the process before and after single operations with automatic GC disabled.
func measureOperation(t *testing.T, settings measurementSettings, op measuredOperation) operationReading {
	t.Helper()
	run := func() {
		if err := op.run(); err != nil {
			t.Fatalf("%s: %v", op.name, err)
		}
	}
	for range settings.WarmupCount {
		run()
	}
	reading := operationReading{Name: op.name, SamplesNs: make([]int64, settings.SampleCount)}
	for index := range reading.SamplesNs {
		start := time.Now()
		run()
		reading.SamplesNs[index] = time.Since(start).Nanoseconds()
	}
	for _, sample := range reading.SamplesNs {
		if sample == 0 {
			reading.ZeroTimingSamples++
		}
	}
	sorted := slices.Clone(reading.SamplesNs)
	slices.Sort(sorted)
	reading.P50Ns = sorted[(50*len(sorted)+99)/100-1]
	reading.P99Ns = sorted[(99*len(sorted)+99)/100-1]

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range settings.SampleCount {
		run()
	}
	runtime.ReadMemStats(&after)
	reading.Mallocs = after.Mallocs - before.Mallocs
	reading.AllocatedBytes = after.TotalAlloc - before.TotalAlloc
	reading.AllocsPerOp = float64(reading.Mallocs) / float64(settings.SampleCount)
	reading.BytesPerOp = float64(reading.AllocatedBytes) / float64(settings.SampleCount)

	previousGc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(previousGc)
	for range settings.HeapSampleCount {
		runtime.GC()
		runtime.ReadMemStats(&before)
		run()
		runtime.ReadMemStats(&after)
		reading.PeakHeapAllocBytes = max(reading.PeakHeapAllocBytes, before.HeapAlloc, after.HeapAlloc)
		if after.HeapAlloc > before.HeapAlloc {
			reading.PeakExtraHeapBytes = max(reading.PeakExtraHeapBytes, after.HeapAlloc-before.HeapAlloc)
		}
		if after.StackInuse > before.StackInuse {
			reading.PeakExtraStack = max(reading.PeakExtraStack, after.StackInuse-before.StackInuse)
		}
		if after.NumGC != before.NumGC {
			reading.HeapSamplesWithGc++
		}
	}
	return reading
}

// Keeps an explicit cohort live across a collection, excluding the already allocated holder.
func measureRetainedKeys[K any](t *testing.T, algorithm string, count int, create func([]byte) (K, error)) retainedKeyReading {
	t.Helper()
	keys := make([]K, count)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for index := range keys {
		seed := benchSeed(index + 1)
		key, err := create(seed[:])
		if err != nil {
			t.Fatalf("%s retained key: %v", algorithm, err)
		}
		keys[index] = key
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(keys)
	return retainedKeyReading{
		Algorithm:      algorithm,
		BeforeHeap:     before.HeapAlloc,
		AfterHeap:      after.HeapAlloc,
		TotalLiveDelta: int64(after.HeapAlloc) - int64(before.HeapAlloc),
	}
}

// Records the running target and the settings relevant to code generation, if the binary carries them.
func benchTarget() measurementTarget {
	runtimeName, userAgent := benchRuntime()
	tags := append([]string{}, benchBuildTags...)
	slices.Sort(tags)
	target := measurementTarget{
		GoVersion:  runtime.Version(),
		Goos:       runtime.GOOS,
		Goarch:     runtime.GOARCH,
		NumCpu:     runtime.NumCPU(),
		Gomaxprocs: runtime.GOMAXPROCS(0),
		Leg:        os.Getenv("SIDECAR_LEG"),
		Runtime:    runtimeName,
		UserAgent:  userAgent,
		BuildTags:  tags,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		target.Build = make(map[string]string)
		for _, setting := range info.Settings {
			switch setting.Key {
			case "-tags", "GOFIPS140", "GOEXPERIMENT", "CGO_ENABLED", "GOAMD64", "GOARM64", "GOWASM", "vcs.revision", "vcs.modified":
				target.Build[setting.Key] = setting.Value
			}
		}
	}
	return target
}

// Runs the same workload twice in one process. A reported observation is independent of the owner
// decision on speed or an integrated extension's memory budget.
func TestSignBench(t *testing.T) {
	if os.Getenv(signBenchEnabled) != "1" {
		t.Skip("measure explicitly with SIDECAR_SIGNBENCH=1")
	}
	settings := defaultMeasurementSettings()
	target := benchTarget()
	operations, helloChecks := benchOperations(t, settings.BodyByteCount)
	for round := 1; round <= 2; round++ {
		report := measurementReport{
			Target:                    target,
			Settings:                  settings,
			Round:                     round,
			Algorithms:                []string{"Ed25519", "ML-DSA-65"},
			MldsaContext:              benchMldsaOptions.Context,
			Ed25519PublicKeyBytes:     ed25519.PublicKeySize,
			Mldsa65PublicKeyBytes:     mldsa.MLDSA65PublicKeySize,
			Ed25519SignatureBytes:     ed25519.SignatureSize,
			Mldsa65SignatureBytes:     mldsa.MLDSA65SignatureSize,
			MldsaPrivateObjectBytes:   unsafe.Sizeof(mldsa.PrivateKey{}),
			HelloDoubleChecks:         helloChecks,
			HelloPrimitiveChecks:      2 * helloChecks,
			Operations:                make([]operationReading, 0, len(operations)),
			RetainedPrivateKeyCohorts: make([]retainedKeyReading, 0, 3),
		}
		for _, op := range operations {
			report.Operations = append(report.Operations, measureOperation(t, settings, op))
		}
		report.RetainedPrivateKeyCohorts = append(report.RetainedPrivateKeyCohorts,
			measureRetainedKeys(t, "ed25519", settings.RetainedKeyCount, func(seed []byte) (ed25519.PrivateKey, error) {
				return ed25519.NewKeyFromSeed(seed), nil
			}),
			measureRetainedKeys(t, "mldsa65", settings.RetainedKeyCount, func(seed []byte) (*mldsa.PrivateKey, error) {
				return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			}),
			measureRetainedKeys(t, "double", settings.RetainedKeyCount, newBenchPrivateKeys),
		)
		data, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s%s", signBenchReportPrefix, data)
	}
}
