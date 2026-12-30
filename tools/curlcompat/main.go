// curlcompat runs the cases of curl/testdata/compat with real curl 8, in a Debian container without a network, against the
// server of package curl/compat, and records what it did:
//
//	go run ./tools/curlcompat              the cases that have no answer yet
//	go run ./tools/curlcompat -all         every case, as after a change of the files, the server or the image
//	go run ./tools/curlcompat -only forms  the cases under one heading, printed and not recorded
//
// The recorded answers are in the repository, so the tests need no container.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	shell "github.com/urnetwork/sidecar/bash/compat"
	"github.com/urnetwork/sidecar/curl/compat"
)

const (
	image  = "sidecar/curlcompat"
	folder = "curl/testdata/compat"
)

func main() {
	all := flag.Bool("all", false, "record every case again")
	only := flag.String("only", "", "print what the real curl does with the cases under a `heading`")
	flag.Parse()
	if err := record(*all, *only); err != nil {
		fmt.Fprintln(os.Stderr, "curlcompat:", err)
		os.Exit(1)
	}
}

func record(all bool, only string) error {
	families, err := shell.ReadFamilies(folder)
	if err != nil {
		return err
	}
	recorded, scripts := map[*shell.Family]map[string]*shell.Entry{}, []string{}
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
				entry := &shell.Entry{Script: one.Script, Real: real}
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

// What real curl does with each script.
func answer(scripts []string) (map[string]*shell.Answer, error) {
	if len(scripts) == 0 {
		return nil, nil
	}
	tree, err := os.ReadFile(folder + "/tree.sh")
	if err != nil {
		return nil, err
	}
	if err := buildImage(); err != nil {
		return nil, err
	}
	asked, err := json.Marshal(map[string]any{"tree": string(tree), "scripts": scripts})
	if err != nil {
		return nil, err
	}
	words := []string{"run", "-i", "--rm", "--network", "none", "--hostname", "ur"}
	for _, host := range compat.Hosts {
		words = append(words, "--add-host", host+":127.0.0.1")
	}
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command := exec.Command("docker", append(words, image)...)
	command.Stdin, command.Stdout, command.Stderr = bytes.NewReader(asked), stdout, stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("the container: %w: %s", err, stderr)
	}
	found := []*shell.Answer{}
	if err := json.Unmarshal(stdout.Bytes(), &found); err != nil {
		return nil, err
	}
	if len(found) != len(scripts) {
		return nil, fmt.Errorf("%d answers to %d scripts", len(found), len(scripts))
	}
	answers := map[string]*shell.Answer{}
	for i, one := range found {
		answers[scripts[i]] = compat.Plain(one)
	}
	return answers, nil
}

// Builds the program that runs inside, for the container's processor, and the image around it.
func buildImage() error {
	arch, err := exec.Command("docker", "version", "--format", "{{.Server.Arch}}").Output()
	if err != nil {
		return fmt.Errorf("docker: %w", err)
	}
	made, err := os.MkdirTemp("", "curlcompat")
	if err != nil {
		return err
	}
	defer os.RemoveAll(made)
	build := exec.Command("go", "build", "-o", filepath.Join(made, "inside"), "./tools/curlcompat/inside")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+strings.TrimSpace(string(arch)), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build what runs inside: %w: %s", err, out)
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", image, "-f", "tools/curlcompat/Dockerfile", made).CombinedOutput(); err != nil {
		return fmt.Errorf("build the image: %w: %s", err, out)
	}
	return nil
}
