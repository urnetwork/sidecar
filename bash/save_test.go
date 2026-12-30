package bash

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"
	"testing"
	"time"
)

// Files that refuse to keep what is written to a name with "refused" in it, as a repository does whose file changed.
type refusingFiles struct {
	*MemoryFiles
}

type refusingFile struct {
	File
}

var errRefused = errors.New("the file changed since it was read")

func (self *refusingFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	file, err := self.MemoryFiles.Open(ctx, name, flag)
	if err != nil || path.Base(name) != "refused" || flag == readOnly {
		return file, err
	}
	return &refusingFile{File: file}, nil
}

func (self *refusingFile) Close() error {
	self.File.Close()
	return &fs.PathError{Op: "close", Path: "refused", Err: errRefused}
}

// A file that couldn't be saved fails the statement that wrote it, by a redirection or by a command, with a word on
// standard error. Nothing goes on as if it were saved.
func TestAFileThatIsNotSavedFailsItsStatement(t *testing.T) {
	const said = "bash: line 1: refused: the file changed since it was read\n"
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
	}{
		{script: "echo x > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "echo x > kept; echo $?; cat kept", stdout: "0\nx\n"},
		{script: "echo x > refused && echo went on", stderr: said, status: 1},
		{script: "echo x > refused || echo noticed", stdout: "noticed\n", stderr: said},
		{script: "set -e; echo x > refused; echo went on", stderr: said, status: 1},
		{script: "if echo x >> refused; then echo went on; fi", stderr: said},
		{script: "! echo x > refused; echo $?", stdout: "0\n", stderr: said},
		{script: "for i in 1 2; do echo $i; done > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "{ echo x; false; } > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "(exit 7) > refused; echo $?", stdout: "7\n", stderr: said},
		{script: "f() { echo x; } > refused; f; echo $?", stdout: "1\n", stderr: strings.Replace(said, "bash", "environment", 1)},
		{script: "echo a | cat > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "set -o pipefail; echo a > refused | cat; echo $?", stdout: "1\n", stderr: said},
		{script: "echo x &> refused; echo $?", stdout: "1\n", stderr: said},
		{script: "nosuch 2> refused; echo $?", stdout: "127\n", stderr: said},
		{script: "exec > refused; echo x", stderr: said, status: 1},
		{script: "echo x > kept > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "bash -c 'echo x > refused'; echo $?", stdout: "1\n", stderr: said},
		{script: "false > kept; echo $?; true > kept; echo $?", stdout: "1\n0\n"},
		{script: "echo x | tee refused; echo $?", stdout: "x\n1\n", stderr: "tee: refused: the file changed since it was read\n"},
		{script: "echo x > a; cp a refused; echo $?", stdout: "1\n", stderr: "cp: cannot create regular file 'refused': the file changed since it was read\n"},
		{script: "echo x > a; sort -o refused a; echo $?", stdout: "2\n", stderr: "sort: refused: the file changed since it was read\n"},
		{script: "awk 'BEGIN{print \"x\" > \"refused\"}'; echo $?", stdout: "2\n", stderr: "awk: refused: the file changed since it was read\n"},
		{script: "echo x | dd of=refused status=none; echo $?", stdout: "1\n", stderr: "dd: closing output file 'refused': the file changed since it was read\n"},
		{script: "echo x | sed -n 'w refused'; echo $?", stdout: "4\n", stderr: "sed: couldn't write refused: the file changed since it was read\n"},
		{script: "echo x > a; tar cf refused a; echo $?", stdout: "2\n", stderr: "tar: refused: Cannot write: the file changed since it was read\n"},
		{script: "echo x > a; gzip -c a > refused; echo $?", stdout: "1\n", stderr: said},
		{script: "echo x > refused; sed -i s/x/y/ refused; echo $?", stdout: "4\n", stderr: said + "sed: couldn't write refused: the file changed since it was read\n"},
		{script: "echo x > a; base64 a > refused; echo $?; cat < missing", stdout: "1\n", stderr: said + "bash: line 1: missing: No such file or directory\n", status: 1},
		{script: "true\n\ncat < missing\necho x > refused", stderr: "bash: line 3: missing: No such file or directory\nbash: line 4: refused: the file changed since it was read\n", status: 1},
		{script: "echo x > refused & wait $!; echo $?", stdout: "1\n", stderr: said},
	} {
		files := &refusingFiles{MemoryFiles: NewMemoryFiles(DefaultSettings(), time.Now)}
		if err := files.Mkdir(t.Context(), "/tmp"); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, status, err := reachRun(t, files, nil, one.script)
		if err != nil || stdout != one.stdout || stderr != one.stderr || status != one.status {
			t.Errorf("%s\ngot %q, said %q, status %d, %v\nwant %q, said %q, status %d", one.script, stdout, stderr, status, err, one.stdout, one.stderr, one.status)
		}
	}
}
