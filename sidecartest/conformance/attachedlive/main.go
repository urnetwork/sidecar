//go:build linux

package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
)

func randomText(length int) string {
	text := ""
	for len(text) < length {
		text += strings.ToLower(rand.Text())
	}
	return text[:length]
}

func main() {
	address := flag.String("pretend-model", "", "serve only the pretend model at this loopback address")
	flag.Parse()
	if *address != "" {
		model, err := newPretendModel(*address, os.Stderr, func(turn *modelTurn) *modelSays {
			fmt.Fprintf(os.Stderr, "turn of %q on %s with %q, last %.300q\n", turn.Session, turn.Model, turn.Tools, turn.Last)
			if slices.Contains(turn.Last, "make it") {
				return &modelSays{Command: "echo made > made.txt"}
			}
			return &modelSays{Text: "The list is sorted."}
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "the pretend model answers at "+model.base)
		select {}
	}
}
