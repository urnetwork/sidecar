//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"context"
	"io"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/calc"
)

func init() {
	sidecar.CalcForTest = func(ctx context.Context, words []string, files *sidecar.CalcFilesForTest, stdout io.Writer, stderr io.Writer) int {
		return calc.Run(ctx, &calc.Args{Words: words, Files: &testCalcFiles{files: files}, Stdout: stdout, Stderr: stderr, HasHeader: sidecar.ToolTableHasHeader})
	}
}

type testCalcFiles struct{ files *sidecar.CalcFilesForTest }

func (self *testCalcFiles) Find(_ context.Context, word string) (*calc.File, error) {
	isThere, neighbours := self.files.Find(word)
	return &calc.File{Name: word, IsThere: isThere, Neighbours: neighbours}, nil
}

func (self *testCalcFiles) Open(_ context.Context, name string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(self.files.Read(name))), nil
}
