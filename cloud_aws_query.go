//go:build !ios_extension && !sidecar_http && !sidecar_page

// The adapter's calls to AWS: each a signed HTTPS request to the region's endpoint of one service, its answer read
// whole within CloudAwsSettings.ResponseByteCount, so a long or endless answer costs at most that many bytes. EC2's
// and CloudFormation's Query APIs take a form POST to "/" under a Roles Anywhere session's credentials
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/Query-Requests.html); 401 and 403 mean the cloud refused
// this device's access, which the app reports as removed in the console (§11.3's kept credential). The caller gives
// the http.Client, the engine's, which reaches AWS through the device's own egress.
//
// GetConsoleOutput (Latest) is how the device reads the boot line and the evidence lines of a VM it made (D-CORE-26;
// question storage-plan-cloud-evidence-channel): EC2 keeps the latest 64 KiB, base64 in the answer, and the device
// keeps at most CloudAwsSettings.ConsoleOutputByteCount of it, refusing a longer answer whole.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The API versions the adapter speaks.
const (
	cloudAwsEc2Version            = "2016-11-15"
	cloudAwsCloudFormationVersion = "2010-05-15"
)

// An EC2 instance id.
var cloudAwsInstanceIdPattern = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

// An AWS answer the adapter refused by its status, with AWS's own error code where the answer names one.
type cloudAwsStatusError struct {
	status int
	code   string
}

// The status and code, never the answer's message, which may echo what was asked.
func (self *cloudAwsStatusError) Error() string {
	return fmt.Sprintf("aws answered %d %s", self.status, self.code)
}

// errCloudAwsAccessRemoved for 401 and 403, else errCloudAwsResponse.
func (self *cloudAwsStatusError) Unwrap() error {
	if self.status == http.StatusUnauthorized || self.status == http.StatusForbidden {
		return errCloudAwsAccessRemoved
	}
	return errCloudAwsResponse
}

// The endpoint of service in region, refused unless region is a region's name and the settings name the service's
// endpoint over https.
func cloudAwsEndpoint(settings *CloudAwsSettings, service string, region string) (*url.URL, error) {
	if !cloudAwsRegionPattern.MatchString(region) {
		return nil, errCloudAwsNotOffered
	}
	endpoint, err := url.Parse(strings.ReplaceAll(settings.EndpointUrls[service], "{region}", region))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || (endpoint.Path != "" && endpoint.Path != "/") ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errCloudAwsSettings
	}
	endpoint.Path = ""
	return endpoint, nil
}

// Sends request and reads its answer whole within the settings' bound; a status other than 200 is a
// cloudAwsStatusError carrying the code an XML or JSON error answer names.
func cloudAwsSend(client *http.Client, settings *CloudAwsSettings, request *http.Request) ([]byte, error) {
	if client == nil || settings.ResponseByteCount <= 0 {
		return nil, errCloudAwsSettings
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, settings.ResponseByteCount+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > settings.ResponseByteCount {
		return nil, fmt.Errorf("%w: longer than %d bytes", errCloudAwsResponse, settings.ResponseByteCount)
	}
	if response.StatusCode != http.StatusOK {
		statusError := &cloudAwsStatusError{status: response.StatusCode}
		// EC2 answers <Response><Errors><Error><Code>, CloudFormation <ErrorResponse><Error><Code>, and Roles
		// Anywhere JSON with its code in X-Amzn-ErrorType
		answer := struct {
			Ec2Code            string `xml:"Errors>Error>Code"`
			CloudFormationCode string `xml:"Error>Code"`
		}{}
		if xml.Unmarshal(body, &answer) == nil {
			statusError.code = answer.Ec2Code + answer.CloudFormationCode
		}
		if statusError.code == "" {
			statusError.code, _, _ = strings.Cut(response.Header.Get("X-Amzn-ErrorType"), ":")
		}
		return nil, statusError
	}
	return body, nil
}

// Calls action of service's Query API in region under a session's credentials, with parameters beside Action and
// Version, and returns the answer's XML.
func cloudAwsQuery(ctx context.Context, client *http.Client, settings *CloudAwsSettings,
	credentials *cloudAwsCredentials, service string, region string, action string, parameters url.Values,
	now time.Time) ([]byte, error) {
	version := ""
	switch service {
	case cloudAwsServiceEc2:
		version = cloudAwsEc2Version
	case cloudAwsServiceCloudFormation:
		version = cloudAwsCloudFormationVersion
	default:
		return nil, errCloudAwsSettings
	}
	if credentials == nil || !now.Before(credentials.expiration) {
		return nil, fmt.Errorf("%w: the session has expired", errCloudAwsSign)
	}
	endpoint, err := cloudAwsEndpoint(settings, service, region)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	for name, values := range parameters {
		form[name] = values
	}
	form.Set("Action", action)
	form.Set("Version", version)
	payload := []byte(form.Encode())
	endpoint.Path = "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := cloudAwsSignHmac(request, payload, credentials, region, service, now); err != nil {
		return nil, err
	}
	return cloudAwsSend(client, settings, request)
}

// The latest console output of the instance, decoded, at most the settings' ConsoleOutputByteCount bytes; a longer
// one, or an answer for another instance, is refused whole.
func cloudAwsConsoleOutput(ctx context.Context, client *http.Client, settings *CloudAwsSettings,
	credentials *cloudAwsCredentials, region string, instanceId string, now time.Time) ([]byte, error) {
	if !cloudAwsInstanceIdPattern.MatchString(instanceId) || settings.ConsoleOutputByteCount <= 0 {
		return nil, errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "GetConsoleOutput",
		url.Values{"InstanceId": {instanceId}, "Latest": {"true"}}, now)
	if err != nil {
		return nil, err
	}
	output := struct {
		XMLName    xml.Name `xml:"GetConsoleOutputResponse"`
		InstanceId string   `xml:"instanceId"`
		Output     string   `xml:"output"`
	}{}
	if err := xml.Unmarshal(answer, &output); err != nil || output.InstanceId != instanceId {
		return nil, fmt.Errorf("%w: not this instance's console output", errCloudAwsResponse)
	}
	encoded := strings.Join(strings.Fields(output.Output), "")
	// padding makes the decoded length up to 2 less than DecodedLen, so past that it is too long before decoding
	if int64(base64.StdEncoding.DecodedLen(len(encoded))) > settings.ConsoleOutputByteCount+2 {
		return nil, fmt.Errorf("%w: console output longer than %d bytes", errCloudAwsResponse,
			settings.ConsoleOutputByteCount)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || int64(len(decoded)) > settings.ConsoleOutputByteCount {
		return nil, fmt.Errorf("%w: console output malformed or longer than %d bytes", errCloudAwsResponse,
			settings.ConsoleOutputByteCount)
	}
	return decoded, nil
}
