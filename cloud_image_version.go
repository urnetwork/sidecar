//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Which release's image a sealed computer starts: the one that its bootstrap bundle B names, the newest that the signed
// list of providers pins, whatever release the app is of. The app of another release would otherwise start an image that
// the list doesn't pin, and the person would pay for a machine that their device refuses minutes later. The settings name
// what is newest in the project and the app's own template; a B of no release's version changes neither.

package sidecar

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// A release's version as its images and templates are named by: yyyy.m.d-code.
var cloudImageVersionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,12}$`)

// The version of the image that bootstrapBytes names, "" where they name no release's.
func cloudBootstrapImageVersion(bootstrapBytes []byte) string {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, DefaultEnclaveFormatSettings())
	if err != nil {
		return ""
	}
	// a binary carries 2026.12.27+123, and the release's files 2026.12.27-123
	version := strings.ReplaceAll(bootstrap.GetImageVersion(), "+", "-")
	if !cloudImageVersionPattern.MatchString(version) {
		return ""
	}
	return version
}

// image, a release's image family at Google, as the one image of the version that bootstrap, unpadded base64url, names
// (build/cloud/gcp-publish.zsh's name of it).
func cloudGcpImageOf(image string, bootstrap string) string {
	project, family, isFamily := strings.Cut(image, "/global/images/family/")
	bootstrapBytes, err := base64.RawURLEncoding.DecodeString(bootstrap)
	if !isFamily || err != nil {
		return image
	}
	version := cloudBootstrapImageVersion(bootstrapBytes)
	if version == "" {
		return image
	}
	return project + "/global/images/" + family + "-" + strings.ReplaceAll(version, ".", "-")
}

// templateUrl, the app's own release's (CloudReleaseValues), as that of the version that bootstrapBytes name: each
// release's template starts its own images.
func cloudAwsTemplateOf(templateUrl string, bootstrapBytes []byte) string {
	const file = "/ur-cloud-aws-"
	folder, own, isRelease := strings.Cut(templateUrl, file)
	own, isJson := strings.CutSuffix(own, ".json")
	base, isOwn := strings.CutSuffix(folder, "/ur/"+own)
	version := cloudBootstrapImageVersion(bootstrapBytes)
	if !isRelease || !isJson || !isOwn || version == "" {
		return templateUrl
	}
	return base + "/ur/" + version + file + version + ".json"
}
