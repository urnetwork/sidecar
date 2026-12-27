//go:build ur_engine && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
	"os"
)

// The ur-engine helper's main: confines itself to what its environment names before it loads anything, running
// nothing where it cannot (infer_engine_confine.go), then serves the protocol on its stdio over LiteRT-LM until its
// input ends, and answers the process's exit code. Its settings are the defaults, whose protocol bounds the daemon's
// share.
func InferEngineHelperMain() int {
	settings := DefaultInferSettings()
	confinement, err := parseInferEngineConfineEnvironment(os.Environ())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ur-engine: %s, so it runs nothing\n", err)
		return 2
	}
	if err := inferEngineConfine(confinement, settings, os.Args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ur-engine: %s, so it runs nothing\n", err)
		return 1
	}
	in := newInferEngineInput(os.Stdin, nil, settings.EngineStopTimeout, os.Exit)
	err = inferEngineHelperServe(context.Background(), in, os.Stdout, newInferEngineLiteRt(), inferEngineMethods, settings)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ur-engine: %s\n", err)
		return 1
	}
	return 0
}
