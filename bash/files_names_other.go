//go:build !unix

package bash

func systemFileNames(any) (names FileNames, ok bool) { return FileNames{}, false }
