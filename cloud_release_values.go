//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What only the company behind the apps can give for the person's own cloud (cloud_release_values.json): the names under
// which Google knows the apps, the Google project with the public images, and the Amazon bucket with the template. None of
// them is a secret: every copy of the app holds them, the desktop client's "secret" too (RFC 8252 section 8.5).
//
// They are empty in the source until the owner has them. A build without one offers nothing on that cloud, and says that
// it is a test version (the sdk's setup screen). build/all/run.sh makes no release of such a source: it asks
// build/cloud/manifest's values command, which reads the same file.

package sidecar

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed cloud_release_values.json
var cloudReleaseValuesFile []byte

// The release's values for the person's own cloud.
type CloudReleaseValues struct {
	Format int `json:"format"`
	// The client of the apps and ur, and ur.io's page's.
	GoogleClientId        string `json:"google_client_id"`
	GoogleClientSecret    string `json:"google_client_secret"`
	GoogleBrowserClientId string `json:"google_browser_client_id"`
	// The project that holds the images each release publishes.
	GoogleImageProject string `json:"google_image_project"`
	// The bucket and its region that hold each release's two templates.
	AwsTemplateBucket string `json:"aws_template_bucket"`
	AwsTemplateRegion string `json:"aws_template_region"`
}

// The build's values; a file that doesn't read is none.
var cloudReleaseValues = sync.OnceValue(func() *CloudReleaseValues {
	values, err := parseCloudReleaseValues(cloudReleaseValuesFile)
	if err != nil {
		return &CloudReleaseValues{}
	}
	return values
})

// The values of data, read strictly.
func parseCloudReleaseValues(data []byte) (*CloudReleaseValues, error) {
	values := &CloudReleaseValues{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(values); err != nil || decoder.More() || values.Format != 1 {
		return nil, cloudRefusal(CloudCodeInvalid, "the release's values for the clouds don't read")
	}
	return values, nil
}

// Sets into settings what the values give a build of version, which is empty for a test version: without a version there
// is no template, since each release publishes its own.
func (self *CloudReleaseValues) apply(settings *CloudSettings, version string) {
	settings.Gcp.OauthClientId = self.GoogleClientId
	settings.Gcp.OauthClientSecret = self.GoogleClientSecret
	settings.Gcp.OauthBrowserClientId = self.GoogleBrowserClientId
	if self.GoogleImageProject != "" {
		family := "projects/" + self.GoogleImageProject + "/global/images/family/"
		settings.Gcp.KindImages = map[string]string{
			CloudKindIndexer:        family + "ur-indexer",
			CloudKindIndexerEnclave: family + "ur-enclave",
			CloudKindAgentsEnclave:  family + "ur-enclave",
		}
	}
	if self.AwsTemplateBucket != "" && self.AwsTemplateRegion != "" && version != "" {
		settings.Aws.TemplateUrl = self.awsTemplateUrl("ur-cloud-aws", version)
		settings.Aws.DeviceTemplateUrl = self.awsTemplateUrl("ur-cloud-aws-device", version)
	}
}

// Where build/cloud/aws-publish.zsh puts the release's template named name (build/cloud/manifest's row).
func (self *CloudReleaseValues) awsTemplateUrl(name string, version string) string {
	// a binary carries 2026.12.27+123, and the release's files 2026.12.27-123
	version = strings.ReplaceAll(version, "+", "-")
	return "https://" + self.AwsTemplateBucket + ".s3." + self.AwsTemplateRegion + ".amazonaws.com/ur/" + version + "/" + name + "-" + version + ".json"
}
