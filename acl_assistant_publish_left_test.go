//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

package sidecar

func init() {
	aclAssistantNamesLeft = func(state *AclState, sidecarId Id) int {
		return len(tlsNameEndlessAt(state, sidecarId, aclTestNow))
	}
}
