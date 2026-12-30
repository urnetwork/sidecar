// bashcorpus records what bash and GNU's commands answer to the scripts of bash/testdata/corpus.txt, each in a folder
// of its own with the same files, in a Debian container without a network (DESIGN-COMPUTE §61, SHL-9):
//
//	go run ./tools/bashcorpus            writes bash/testdata/corpus.json
//
// Each line of the corpus is a script, but for headings that begin with ### and for the lines of a here-document. The
// files are made by bash/testdata/files.sh, which the package's test runs too, in its own shell.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const (
	image  = "sidecar/bashcorpus"
	folder = "bash/testdata/"
)

// Where a line opens a here-document, whose word is in capitals.
var hereDocument = regexp.MustCompile(`<<-?'?([A-Z]+)`)

// One script and its answer.
type entry struct {
	Script string `json:"script"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Status int    `json:"status"`
}

func main() {
	if err := record(); err != nil {
		fmt.Fprintln(os.Stderr, "bashcorpus:", err)
		os.Exit(1)
	}
}

func record() error {
	corpus, err := os.ReadFile(folder + "corpus.txt")
	if err != nil {
		return err
	}
	files, err := os.ReadFile(folder + "files.sh")
	if err != nil {
		return err
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", image, "tools/bashcorpus").CombinedOutput(); err != nil {
		return fmt.Errorf("build the image: %w: %s", err, out)
	}
	started, err := exec.Command("docker", "run", "-d", "--rm", "--network", "none", image, "sleep", "600").Output()
	if err != nil {
		return fmt.Errorf("start the container: %w", err)
	}
	container := strings.TrimSpace(string(started))
	defer exec.Command("docker", "rm", "-f", container).Run()
	entries := []*entry{}
	for _, script := range scripts(string(corpus)) {
		if err := run(container, "rm -rf /tmp/w; mkdir /tmp/w; cd /tmp/w\n"+string(files), &entry{}); err != nil {
			return err
		}
		one := &entry{Script: script}
		if err := run(container, script, one); err != nil {
			return err
		}
		entries = append(entries, one)
	}
	encoded := bytes.Buffer{}
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(entries); err != nil {
		return err
	}
	return os.WriteFile(folder+"corpus.json", encoded.Bytes(), 0o644)
}

// Runs a script as the package's test does: from a file named bash, in /tmp/w, in the C locale and UTC.
func run(container string, script string, one *entry) error {
	command := exec.Command("docker", "exec", "-i", "-w", "/tmp", container, "env", "-i", "HOME=/tmp/w", "PATH=/usr/bin:/bin", "LC_ALL=C", "TZ=UTC", "bash", "-c",
		`mkdir -p /tmp/w; cd /tmp/w; exec -a bash bash -c "$(cat)" bash </dev/stdin`)
	command.Stdin = strings.NewReader(script)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command.Stdout, command.Stderr = stdout, stderr
	err := command.Run()
	if _, ended := err.(*exec.ExitError); err != nil && !ended {
		return err
	}
	one.Stdout, one.Stderr, one.Status = stdout.String(), stderr.String(), command.ProcessState.ExitCode()
	return nil
}

// The scripts of a corpus: a line each, with the lines of a here-document it opens.
func scripts(corpus string) []string {
	found, lines := []string{}, strings.Split(strings.TrimRight(corpus, "\n"), "\n")
	for at := 0; at < len(lines); at++ {
		script := lines[at]
		if strings.HasPrefix(script, "###") || script == "" {
			continue
		}
		if opened := hereDocument.FindStringSubmatch(script); opened != nil {
			word := opened[1]
			for at+1 < len(lines) {
				at += 1
				script += "\n" + lines[at]
				if strings.TrimLeft(lines[at], "\t") == word {
					break
				}
			}
		}
		found = append(found, script)
	}
	return found
}
