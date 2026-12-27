//go:build linux

// The release operator's controller for one path of two harnesses: the hook at the end of a turn, of Claude Code 2.1.334 and of
// Codex 0.172.0 (../ATTACHED.md). run.sh builds it, starts it in a container without a network, and writes the evidence. It is in no
// release. It needs no account and no key: the harness asks a pretend model on the container's own loopback.
//
// Without arguments it is the driver that TestAttachedLivePath starts. Its places come from attached-check.json beside it.

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func randomText(length int) string {
	text := ""
	for len(text) < length {
		text += strings.ToLower(rand.Text())
	}
	return text[:length]
}

func main() {
	front := flag.String("front", "", "stand for the release's hosts at this address: <the test server's list of hosts> <its certificates> <file for the certificates to trust>")
	names := flag.Bool("names", false, "stand for the internet's name servers at these addresses, with what /etc/hosts says")
	flag.Parse()
	var err error
	if *names {
		err = serveNames(flag.Args())
	} else if *front != "" {
		var hosts map[string]string
		if hosts, err = frontHosts(flag.Arg(0)); err == nil {
			err = serveFront(*front, hosts, flag.Arg(1), flag.Arg(2))
		}
	} else {
		err = drive()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func drive() error {
	program, err := os.Executable()
	if err != nil {
		return err
	}
	encoded, err := os.ReadFile(filepath.Join(filepath.Dir(program), "attached-check.json"))
	if err != nil {
		return err
	}
	config, request := &checkConfig{}, &checkRequest{}
	if err := json.Unmarshal(encoded, config); err != nil {
		return err
	}
	if err := json.NewDecoder(os.Stdin).Decode(request); err != nil {
		return err
	}
	report, err := os.OpenFile(config.Report, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer report.Close()
	home, err := os.Getwd()
	if err != nil {
		return err
	}
	// less than the test's own limit, so that everything started here also ends here
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	made := &check{request: request, config: config, begun: time.Now(), report: report, release: make(chan struct{}), result: "beds-" + randomText(20)}
	transcript, err := made.run(ctx, home)
	if err != nil {
		made.saw("FAILED: %v", err)
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(transcript)
}
