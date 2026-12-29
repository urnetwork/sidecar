// summary prints what the runs of the session scenarios came to (package session): go run ./bench/session/summary <results.jsonl>...
package main

import (
	"fmt"
	"os"

	"github.com/urnetwork/sidecar/bench/session"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: summary <results.jsonl>...")
		os.Exit(64)
	}
	results := []*session.Result{}
	for _, name := range os.Args[1:] {
		read, err := session.ReadResults(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		results = append(results, read...)
	}
	session.Summarize(results, os.Stdout)
}
