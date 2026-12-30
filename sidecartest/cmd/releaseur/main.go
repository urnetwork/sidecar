//go:build !js

// Builds the `ur` that a test turns into any test release's (computetest.FakeReleaseUr): this tree's own, with the
// declarations a release writes into its source read from a region of the binary instead. It runs on the machine that has
// the Go toolchain, and a test in the worker is given the file it makes:
//
//	go run ./sidecartest/cmd/releaseur -source . -output /tmp/release-ur -goarch arm64
//
// It is not a release: until a test writes the region it takes our own release keys alone, which sign no test release, and
// refuses every update.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

func main() {
	args := &computetest.FakeReleaseUrBuildArgs{Replace: map[string]string{}}
	flag.StringVar(&args.Source, "source", ".", "the sidecar checkout to build")
	flag.StringVar(&args.Output, "output", "", "where the binary goes")
	flag.StringVar(&args.Goos, "goos", "linux", "the system it is for")
	flag.StringVar(&args.Goarch, "goarch", "", "the architecture it is for; empty is this machine's")
	flag.StringVar(&args.Go, "go", "go", "the go command that builds it")
	flag.Func("replace", "a source file and the file that stands for it, NAME=PATH; may repeat", func(value string) error {
		name, stand, ok := strings.Cut(value, "=")
		if !ok {
			return fmt.Errorf("%q is not NAME=PATH", value)
		}
		args.Replace[name] = stand
		return nil
	})
	scripts := flag.String("scripts", "", "the folder of ur.io's install.sh, uninstall.sh and uninstall.ps1, copied beside the binary")
	flag.Parse()
	if args.Output == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := computetest.BuildFakeReleaseUr(ctx, args, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "releaseur:", err)
		os.Exit(1)
	}
	if *scripts == "" {
		return
	}
	for _, name := range []string{"install.sh", "uninstall.sh", "uninstall.ps1"} {
		script, err := os.ReadFile(filepath.Join(*scripts, name))
		if err == nil {
			err = os.WriteFile(filepath.Join(filepath.Dir(args.Output), name), script, 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "releaseur:", err)
			os.Exit(1)
		}
	}
}
