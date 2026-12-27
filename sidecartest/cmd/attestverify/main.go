//go:build !ios_extension && !sidecar_http

// Verifies recorded CPU evidence with this tree's own verifier, on whatever platform it was built for, and says which
// modules that build linked. A test builds it for a page (GOOS=js GOARCH=wasm), runs it in Node on the evidence its
// native verifier read, and compares the two:
//
//	attestverify input.json
//
// It dials nothing: a vendor's certificates and revocation lists come from the input, and one that is not there is not
// found. Its one JSON document is all it prints, so any other byte on its output or its error output was written by a
// library it links.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/urnetwork/sidecar"
)

// What to verify, and what the verifier reads beside it.
type verifyInput struct {
	NowMs      int64                      `json:"now_ms"`
	Policy     *sidecar.ComputePolicy     `json:"policy"`
	CacheUrl   string                     `json:"cache_url"`
	Collateral map[string]*recordedAnswer `json:"collateral"`
	Cases      []*verifyCase              `json:"cases"`
}

// One answer of the collateral cache, by its url in the input.
type recordedAnswer struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}

// One piece of evidence and what its device expects of it.
type verifyCase struct {
	Name     string                  `json:"name"`
	Evidence *sidecar.AttestEvidence `json:"evidence"`
	Scheme   sidecar.AttestScheme    `json:"scheme"`
	Expected *sidecar.AttestExpected `json:"expected"`
}

// What the program prints.
type verifyOutput struct {
	Goos     string           `json:"goos"`
	Goarch   string           `json:"goarch"`
	Modules  []*linkedModule  `json:"modules"`
	Verdicts []*verifyVerdict `json:"verdicts"`
}

// One module of the build, and what stands in its place.
type linkedModule struct {
	Path           string `json:"path"`
	Version        string `json:"version"`
	Replace        string `json:"replace"`
	ReplaceVersion string `json:"replace_version"`
}

// What the verifier answered for one case.
type verifyVerdict struct {
	Name   string   `json:"name"`
	Passed bool     `json:"passed"`
	Checks []string `json:"checks"`
	Error  string   `json:"error"`
	Signer string   `json:"signer"`
}

// A clock that stands at the input's time.
type inputClock struct {
	sidecar.RealClock
	now time.Time
}

// See sidecar.Clock.
func (self *inputClock) Now() time.Time {
	return self.now
}

// Answers the cache's requests from the input.
type recordedTransport map[string]*recordedAnswer

// See http.RoundTripper.
func (self recordedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	answer := self[request.URL.String()]
	if answer == nil {
		answer = &recordedAnswer{Status: http.StatusNotFound}
	}
	header := answer.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{Status: http.StatusText(answer.Status), StatusCode: answer.Status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: header, Body: io.NopCloser(bytes.NewReader(answer.Body)), ContentLength: int64(len(answer.Body)), Request: request}, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "attestverify:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("want one input file, not %d", len(args))
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	input := &verifyInput{}
	if err := json.Unmarshal(data, input); err != nil {
		return err
	}
	clock := &inputClock{now: time.UnixMilli(input.NowMs)}
	collateral, err := sidecar.NewAttestCollateralClient(&sidecar.AttestCollateralClientArgs{
		CacheUrl: input.CacheUrl, CacheHttpClient: &http.Client{Transport: recordedTransport(input.Collateral)}, Clock: clock,
	})
	if err != nil {
		return err
	}
	verifier, err := sidecar.NewAttestVerifier(&sidecar.AttestVerifierArgs{
		Policy: func() (*sidecar.ComputePolicy, error) { return input.Policy, nil }, Collateral: collateral, Name: "attestverify", Clock: clock,
	})
	if err != nil {
		return err
	}
	output := &verifyOutput{Goos: runtime.GOOS, Goarch: runtime.GOARCH, Modules: linkedModules(), Verdicts: []*verifyVerdict{}}
	for _, one := range input.Cases {
		pass, err := verifier.Verify(context.Background(), one.Evidence, one.Scheme, one.Expected)
		verdict := &verifyVerdict{Name: one.Name, Passed: err == nil && pass != nil, Checks: sidecar.AttestChecksOf(err)}
		if err != nil {
			verdict.Error = err.Error()
		}
		if verdict.Passed && pass.Snp != nil {
			verdict.Signer = pass.Snp.Signer
		}
		output.Verdicts = append(output.Verdicts, verdict)
	}
	return json.NewEncoder(os.Stdout).Encode(output)
}

// The modules this build linked, as its toolchain wrote them into it.
func linkedModules() []*linkedModule {
	modules := []*linkedModule{}
	build, ok := debug.ReadBuildInfo()
	if !ok {
		return modules
	}
	for _, module := range build.Deps {
		linked := &linkedModule{Path: module.Path, Version: module.Version}
		if module.Replace != nil {
			linked.Replace, linked.ReplaceVersion = module.Replace.Path, module.Replace.Version
		}
		modules = append(modules, linked)
	}
	return modules
}
