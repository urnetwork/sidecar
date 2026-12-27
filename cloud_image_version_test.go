//go:build !js

package sidecar

import (
	"encoding/base64"
	"testing"
)

// An app of any release starts the image that the bundle names, and a bundle of no release's image changes nothing.
func TestCloudStartsTheImageThatIsPinned(t *testing.T) {
	const family = "projects/images-example/global/images/family/ur-enclave"
	const template = "https://templates-example.s3.us-east-2.amazonaws.com/ur/2026.12.1-4/ur-cloud-aws-2026.12.1-4.json"
	for version, want := range map[string][2]string{
		"2026.12.27+123": {"projects/images-example/global/images/ur-enclave-2026-12-27-123",
			"https://templates-example.s3.us-east-2.amazonaws.com/ur/2026.12.27-123/ur-cloud-aws-2026.12.27-123.json"},
		"2026.12.27-123": {"projects/images-example/global/images/ur-enclave-2026-12-27-123",
			"https://templates-example.s3.us-east-2.amazonaws.com/ur/2026.12.27-123/ur-cloud-aws-2026.12.27-123.json"},
		"../another": {family, template},
	} {
		_, args := testEnclaveBootstrap(t)
		args.ImageVersion = version
		bootstrapBytes, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		encoded := base64.RawURLEncoding.EncodeToString(bootstrapBytes)
		if got := cloudGcpImageOf(family, encoded); got != want[0] {
			t.Errorf("%s at Google: %s", version, got)
		}
		if got := cloudAwsTemplateOf(template, bootstrapBytes); got != want[1] {
			t.Errorf("%s at AWS: %s", version, got)
		}
		// one image that is named, and a template of nobody's release
		if named := "projects/p/global/images/one"; cloudGcpImageOf(named, encoded) != named {
			t.Errorf("%s replaced a named image", version)
		}
		if other := "https://templates-example.s3.us-east-2.amazonaws.com/mine.json"; cloudAwsTemplateOf(other, bootstrapBytes) != other {
			t.Errorf("%s replaced another template", version)
		}
	}
	if cloudGcpImageOf(family, "") != family || cloudAwsTemplateOf(template, nil) != template {
		t.Error("without a bundle another image")
	}
}
