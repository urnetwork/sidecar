// bashcompat runs the cases of bash/testdata/compat in a Debian container without a network, with real bash and the real
// commands over the same /evs and /tmp as the tests have, and records what they did (package bash/compat):
//
//	go run ./tools/bashcompat            the cases that have no answer yet
//	go run ./tools/bashcompat -all       every case, as after a change of the tree or of the image
//	go run ./tools/bashcompat -only sort the cases of one command, printed and not recorded
//
// The recorded answers are in the repository, so the tests need no container.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/bash/compat"
)

const (
	image  = "sidecar/bashcompat"
	folder = "bash/testdata/compat"
	// How many containers share the cases.
	containerCount = 6
)

func main() {
	all := flag.Bool("all", false, "record every case again")
	only := flag.String("only", "", "print what the real `command` does with its cases")
	flag.Parse()
	if err := record(*all, *only); err != nil {
		fmt.Fprintln(os.Stderr, "bashcompat:", err)
		os.Exit(1)
	}
}

func record(all bool, only string) error {
	families, err := compat.ReadFamilies(folder)
	if err != nil {
		return err
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", image, "tools/bashcompat").CombinedOutput(); err != nil {
		return fmt.Errorf("build the image: %w: %s", err, out)
	}
	recorded, scripts := map[*compat.Family]map[string]*compat.Entry{}, []string{}
	for _, family := range families {
		if recorded[family], err = family.Entries(); err != nil {
			return err
		}
		for _, one := range family.Cases {
			if only == one.Command || only == "" && (all || recorded[family][one.Script] == nil) {
				scripts = append(scripts, one.Script)
			}
		}
	}
	answers, err := answer(scripts)
	if err != nil {
		return err
	}
	for _, family := range families {
		for _, one := range family.Cases {
			real := answers[one.Script]
			switch {
			case real == nil:
			case only != "":
				if one.Command == only {
					fmt.Printf("%s: %s\n  %d %q\n  said %q\n  left %q\n", one.Class, one.Script, real.Status, real.Stdout, real.Stderr, real.Changes)
				}
			default:
				entry := &compat.Entry{Script: one.Script, Real: real}
				if before := recorded[family][one.Script]; before != nil {
					entry.Ours = before.Ours
				}
				recorded[family][one.Script] = entry
			}
		}
		if only == "" {
			if err := family.WriteEntries(recorded[family]); err != nil {
				return err
			}
		}
	}
	fmt.Printf("%d cases ran\n", len(answers))
	return nil
}

// What the real commands do with each script.
func answer(scripts []string) (map[string]*compat.Answer, error) {
	tree, err := os.ReadFile(folder + "/tree.sh")
	if err != nil || len(scripts) == 0 {
		return nil, err
	}
	stateLock, answers, errs := sync.Mutex{}, map[string]*compat.Answer{}, []error{}
	group := sync.WaitGroup{}
	for part := range slices.Chunk(scripts, (len(scripts)+containerCount-1)/containerCount) {
		group.Go(func() {
			found, err := container(string(tree), part)
			stateLock.Lock()
			defer stateLock.Unlock()
			errs = append(errs, err)
			for i, one := range found {
				answers[part[i]] = one
			}
		})
	}
	group.Wait()
	return answers, errors.Join(errs...)
}

// One container's share: run.py's answers, in the order of scripts.
func container(tree string, scripts []string) ([]*compat.Answer, error) {
	asked, err := json.Marshal(map[string]any{"tree": tree, "scripts": scripts})
	if err != nil {
		return nil, err
	}
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command := exec.Command("docker", "run", "-i", "--rm", "--network", "none", "--hostname", "ur", image)
	command.Stdin, command.Stdout, command.Stderr = bytes.NewReader(asked), stdout, stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("the container: %w: %s", err, stderr)
	}
	reply := struct {
		Answers []*compat.Answer `json:"answers"`
	}{}
	if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil {
		return nil, err
	}
	if len(reply.Answers) != len(scripts) {
		return nil, fmt.Errorf("%d answers to %d scripts", len(reply.Answers), len(scripts))
	}
	return reply.Answers, nil
}
