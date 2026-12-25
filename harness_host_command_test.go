//go:build !ios_extension && !sidecar_http

package sidecar

// Which shell commands a host takes for a build or a test (harness_host_command.go).

import "testing"

// DUE-18. Each shape an agent writes a build or a test in, and those that
// could reach past their directory or do something twice.
func TestHarnessHostCommand(t *testing.T) {
	for _, sample := range []struct {
		command   string
		directory string
		test      bool
	}{
		{command: "go test ./...", test: true},
		{command: "CGO_ENABLED=0 go test -run '^TestA' ./pkg", test: true},
		{command: "cd shards/07 && make test", directory: "shards/07", test: true},
		{command: "cd shards/07 && make test 2>&1 | tee run.log", directory: "shards/07", test: true},
		{command: "cd pkg/auth && go test ./...", directory: "pkg/auth", test: true},
		{command: "npm run test:unit", test: true},
		{command: "python3 -m pytest tests", test: true},
		{command: "pytest -q", test: true},
		{command: "make -j4 build"},
		{command: "make -j8 test", test: true},
		{command: "make run test"},
		{command: "make test deploy"},
		{command: "go run test"},
		{command: "git checkout test"},
		{command: "./integration.sh 7"},
		{command: "make test; rm -rf out"},
		{command: "make test && make publish"},
		{command: "go test ./... | sh"},
		{command: "make test $(cat targets)"},
		{command: "make test " + humanOpen + "human:key" + humanClose},
		{command: "cd /srv && make test"},
		{command: "cd ../other && make test"},
		{command: "cd shards/07 && cp out ../shared"},
		{command: "cd shards/07 && make test OUT=/work/out"},
		{command: "cd shards/07 && cd nested && make test"},
	} {
		directory, _, _ := harnessCommandDirectory(sample.command)
		if directory != sample.directory || harnessTestCommand(sample.command) != sample.test {
			t.Errorf("%q reads as directory %q, test %t", sample.command, directory, !sample.test)
		}
	}
}
