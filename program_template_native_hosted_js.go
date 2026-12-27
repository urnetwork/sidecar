//go:build js && !ios_extension && !sidecar_http

// A page previews templates for the member's repositories on evs alone: it holds no connection's token (§25.6).
package sidecar

import "context"

// None.
func (self *programTemplateNative) connectedHost(ctx context.Context, repository string) (programTemplateGitHost, error) {
	return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedBrowser, nil, "A repository on a git host is read in the app or on the command line.")
}
