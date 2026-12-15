//go:build !ios_extension && !sidecar_http

// Each `ur` release carries the compute policy current at its build (DESIGN-COMPUTE §5.4). The build's pin embeds
// the matching policy and signature from attest_policy_release/ after the publish step writes them. A source build
// without a published copy starts with no policy. The device verifies the copy under this build's pins and uses it
// as a lower bound for future policies (ComputePolicyStore).

package sidecar

import (
	"errors"
	"io/fs"
)

// The directory the copy is embedded from.
const computePolicyReleaseDirectory = "attest_policy_release"

// The release's copy, its document and signature, or nil and nil where this build carries none. One without the other
// is an error: a release whose publish step wrote half a copy.
func computePolicyReleaseCopy() (document []byte, signature []byte, err error) {
	return computePolicyReleaseCopyFrom(computePolicyReleaseFiles, computePolicyReleaseDirectory)
}

// As computePolicyReleaseCopy, from files' directory, the seam tests read another tree through.
func computePolicyReleaseCopyFrom(files fs.FS, directory string) (document []byte, signature []byte, err error) {
	document, documentErr := fs.ReadFile(files, directory+"/"+computePolicyReleaseDocumentName)
	signature, signatureErr := fs.ReadFile(files, directory+"/"+computePolicyReleaseSignatureName)
	documentAbsent := errors.Is(documentErr, fs.ErrNotExist)
	signatureAbsent := errors.Is(signatureErr, fs.ErrNotExist)
	switch {
	case documentAbsent && signatureAbsent:
		return nil, nil, nil
	case documentErr != nil || signatureErr != nil:
		return nil, nil, errors.New("the release's copy of the compute policy is incomplete")
	}
	return document, signature, nil
}
