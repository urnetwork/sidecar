//go:build ios_extension

package sidecar

import "context"

// The extension erases nothing and shows nothing of a deleted account: the app asks (identity_deleted_question.go).
func (self *Sidecar) expiredQuestion(generation int64) func(ctx context.Context, byJwt string) bool {
	return nil
}
