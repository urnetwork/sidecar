//go:build !ios_extension && sidecar_http

package sidecar

// The page Worker composes its read_only directory itself, beside its page.
func (self *MemberReplica) hostDirectory() {}
