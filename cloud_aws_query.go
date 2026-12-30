//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The API versions the adapter speaks.
const (
	cloudAwsEc2Version            = "2016-11-15"
	cloudAwsCloudFormationVersion = "2010-05-15"
)

// An EC2 instance id.
var cloudAwsInstanceIdPattern = &lazyRegexp{expression: `^i-[0-9a-f]{8,17}$`}

// An AWS answer the adapter refused by its status, with AWS's own error code where the answer names one.
type cloudAwsStatusError struct {
	status int
	code   string
}

// The status and code, never the answer's message, which may echo what was asked.
func (self *cloudAwsStatusError) Error() string {
	return fmt.Sprintf("aws answered %d %s", self.status, self.code)
}

// What EC2 says holds an account back, by its error code: a quota, a zone out of machines of the type, or an account
// AWS blocked, never verified or opted out (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html).
// "" for any other code.
func cloudAwsHoldReason(code string) string {
	switch code {
	case "VcpuLimitExceeded", "InstanceLimitExceeded", "VolumeLimitExceeded", "MaxIOPSLimitExceeded":
		return "the AWS account's quota allows no more of this in the region: ask AWS for more, or choose another region or size"
	case "InsufficientInstanceCapacity":
		return "AWS has no machine of this size left in the region now: try later, or choose another region or size"
	case "Blocked", "PendingVerification", "OptInRequired", "AccountDisabled":
		return "AWS holds this account back: see its billing and its messages in the AWS console"
	}
	return ""
}

// errCloudAwsHeld for a code that holds the account back whatever the status, errCloudAwsAccessRemoved for any other
// 401 or 403, else errCloudAwsResponse.
func (self *cloudAwsStatusError) Unwrap() error {
	if cloudAwsHoldReason(self.code) != "" {
		return errCloudAwsHeld
	}
	if self.status == http.StatusUnauthorized || self.status == http.StatusForbidden {
		return errCloudAwsAccessRemoved
	}
	return errCloudAwsResponse
}

// The endpoint of service in region, refused unless region is a region's name and the settings name the service's
// endpoint over https.
func cloudAwsEndpoint(settings *cloudAwsConfig, service string, region string) (*url.URL, error) {
	if !cloudAwsRegionPattern.MatchString(region) {
		return nil, errCloudAwsNotOffered
	}
	if settings == nil || settings.offer == nil {
		return nil, errCloudAwsSettings
	}
	endpoint, err := url.Parse(strings.ReplaceAll(settings.offer.EndpointUrls[service], "{region}", region))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || (endpoint.Path != "" && endpoint.Path != "/") ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errCloudAwsSettings
	}
	endpoint.Path = ""
	return endpoint, nil
}

// Sends request and reads its answer whole within the settings' bound; a status other than 200 or 201 is a
// cloudAwsStatusError carrying the code an XML or JSON error answer names.
func cloudAwsSend(client *http.Client, settings *cloudAwsConfig, request *http.Request) ([]byte, error) {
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
	// Roles Anywhere's creates (CreateSession, CreateTrustAnchor) answer 201, every other call 200
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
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
func cloudAwsQuery(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, service string, region string, action string, parameters url.Values,
	now time.Time) ([]byte, error) {
	version := ""
	switch service {
	case cloudAwsServiceEc2:
		version = cloudAwsEc2Version
	case cloudAwsServiceCloudFormation:
		version = cloudAwsCloudFormationVersion
	case cloudAwsServiceIam:
		// the two that delete the stack's own role are all it asks of the account's users and roles
		if action != "DeleteRolePolicy" && action != "DeleteRole" {
			return nil, errCloudAwsSettings
		}
		version = cloudAwsIamVersion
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

// The latest console output of the instance, decoded, at most maxByteCount bytes; a longer one, or an answer for
// another instance, is refused whole.
func cloudAwsConsoleOutput(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, instanceId string, maxByteCount int64, now time.Time) ([]byte, error) {
	if !cloudAwsInstanceIdPattern.MatchString(instanceId) || maxByteCount <= 0 {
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
	if int64(base64.StdEncoding.DecodedLen(len(encoded))) > maxByteCount+2 {
		return nil, fmt.Errorf("%w: console output longer than %d bytes", errCloudAwsResponse, maxByteCount)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || int64(len(decoded)) > maxByteCount {
		return nil, fmt.Errorf("%w: console output malformed or longer than %d bytes", errCloudAwsResponse, maxByteCount)
	}
	return decoded, nil
}

// A CloudFormation stack as DescribeStacks names it.
type cloudAwsStack struct {
	name    string
	stackId string
	status  string
	created time.Time
}

// Whether the stack stands complete, so its resources and outputs are there: CREATE_COMPLETE, or an update's
// completion, rolled back or not.
func (self *cloudAwsStack) usable() bool {
	return self.status == "CREATE_COMPLETE" || self.status == "UPDATE_COMPLETE" || self.status == "UPDATE_ROLLBACK_COMPLETE"
}

// The stack named stackName, nil where CloudFormation holds none: it answers ValidationError for a name it does not
// know, which a well-formed name can mean nothing else. An answer naming another stack, or more than one, is refused.
func cloudAwsDescribeStack(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, stackName string, now time.Time) (*cloudAwsStack, error) {
	if !cloudAwsStackNamePattern.MatchString(stackName) {
		return nil, errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceCloudFormation, region, "DescribeStacks",
		url.Values{"StackName": {stackName}}, now)
	statusError := &cloudAwsStatusError{}
	if errors.As(err, &statusError) && statusError.status == http.StatusBadRequest && statusError.code == "ValidationError" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stacks := struct {
		XMLName xml.Name `xml:"DescribeStacksResponse"`
		Members []struct {
			StackName   string `xml:"StackName"`
			StackId     string `xml:"StackId"`
			StackStatus string `xml:"StackStatus"`
			Created     string `xml:"CreationTime"`
		} `xml:"DescribeStacksResult>Stacks>member"`
	}{}
	if err := xml.Unmarshal(answer, &stacks); err != nil || len(stacks.Members) != 1 || stacks.Members[0].StackName != stackName {
		return nil, fmt.Errorf("%w: not the stack's description", errCloudAwsResponse)
	}
	member := stacks.Members[0]
	// one that doesn't read is left out
	created, _ := time.Parse(time.RFC3339, member.Created)
	return &cloudAwsStack{name: member.StackName, stackId: member.StackId, status: member.StackStatus, created: created}, nil
}

// An EC2 instance as DescribeInstances names it.
type cloudAwsInstance struct {
	instanceId   string
	state        string
	instanceType string
	zone         string
	isTagged     bool
	// AWS's words for a stop the person did not make, "" otherwise
	stopReason string
}

// The state reason codes of a stop someone asked for: through the API or console, or from inside the VM.
var cloudAwsAskedStopCodes = []string{"Client.UserInitiatedShutdown", "Client.UserInitiatedHibernate", "Client.InstanceInitiatedShutdown"}

// The EC2 Query parameters of a filter on the stack's tag, and on instanceId or a volume's id where one is given.
func cloudAwsStackFilter(stackId Id, idParameter string, id string) url.Values {
	parameters := url.Values{
		"Filter.1.Name":    {"tag:" + cloudAwsStackTag},
		"Filter.1.Value.1": {stackId.String()},
	}
	if id != "" {
		parameters.Set(idParameter, id)
	}
	return parameters
}

// The stack's instances that are not terminated, by its tag and, where instanceId is given, that instance alone. An
// answer with a next page, an instance without the stack's tag, or one id twice is refused.
func cloudAwsDescribeInstances(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, stackId Id, instanceId string, now time.Time) ([]*cloudAwsInstance, error) {
	instances, err := cloudAwsListInstances(ctx, client, settings, credentials, region, stackId, instanceId,
		cloudAwsStackFilter(stackId, "InstanceId.1", instanceId), now)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(instances, func(instance *cloudAwsInstance) bool { return !instance.isTagged }) {
		return nil, fmt.Errorf("%w: an instance that is not the stack's", errCloudAwsResponse)
	}
	return instances, nil
}

// The instances parameters list, each with whether it carries the stack's tag. One that instanceId doesn't name, where
// it names one, or an id twice, is refused.
func cloudAwsListInstances(ctx context.Context, client *http.Client, settings *cloudAwsConfig, credentials *cloudAwsCredentials,
	region string, stackId Id, instanceId string, parameters url.Values, now time.Time) ([]*cloudAwsInstance, error) {
	if instanceId != "" && !cloudAwsInstanceIdPattern.MatchString(instanceId) {
		return nil, errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "DescribeInstances", parameters, now)
	if err != nil {
		return nil, err
	}
	described := struct {
		XMLName   xml.Name `xml:"DescribeInstancesResponse"`
		NextToken string   `xml:"nextToken"`
		Instances []struct {
			InstanceId   string        `xml:"instanceId"`
			State        string        `xml:"instanceState>name"`
			InstanceType string        `xml:"instanceType"`
			Zone         string        `xml:"placement>availabilityZone"`
			ReasonCode   string        `xml:"stateReason>code"`
			Reason       string        `xml:"stateReason>message"`
			Tags         []cloudAwsTag `xml:"tagSet>item"`
		} `xml:"reservationSet>item>instancesSet>item"`
	}{}
	if err := xml.Unmarshal(answer, &described); err != nil || described.NextToken != "" {
		return nil, fmt.Errorf("%w: not one page of instances", errCloudAwsResponse)
	}
	instances := []*cloudAwsInstance{}
	for _, instance := range described.Instances {
		if !cloudAwsInstanceIdPattern.MatchString(instance.InstanceId) ||
			(instanceId != "" && instance.InstanceId != instanceId) ||
			slices.ContainsFunc(instances, func(seen *cloudAwsInstance) bool { return seen.instanceId == instance.InstanceId }) {
			return nil, fmt.Errorf("%w: an instance that is not the stack's", errCloudAwsResponse)
		}
		if instance.State == "terminated" {
			continue
		}
		found := &cloudAwsInstance{instanceId: instance.InstanceId, state: instance.State, instanceType: instance.InstanceType,
			zone: instance.Zone, isTagged: cloudAwsTagged(instance.Tags, stackId)}
		if (instance.State == "stopped" || instance.State == "stopping") && !slices.Contains(cloudAwsAskedStopCodes, instance.ReasonCode) {
			found.stopReason = cloudWords(instance.Reason, settings.ReasonMaxByteCount)
		}
		instances = append(instances, found)
	}
	return instances, nil
}

// An EC2 tag.
type cloudAwsTag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

// Whether tags hold the stack's tag with its id.
func cloudAwsTagged(tags []cloudAwsTag, stackId Id) bool {
	return slices.Contains(tags, cloudAwsTag{Key: cloudAwsStackTag, Value: stackId.String()})
}

// An EBS volume as DescribeVolumes names it.
type cloudAwsVolume struct {
	volumeId string
	sizeGiB  int64
}

// A volume id.
var cloudAwsVolumeIdPattern = &lazyRegexp{expression: `^vol-[0-9a-f]{8,17}$`}

// The stack's volumes by its tag and, where volumeId is given, that volume alone, refused as the instances are.
func cloudAwsDescribeVolumes(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, stackId Id, volumeId string, now time.Time) ([]*cloudAwsVolume, error) {
	if volumeId != "" && !cloudAwsVolumeIdPattern.MatchString(volumeId) {
		return nil, errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "DescribeVolumes",
		cloudAwsStackFilter(stackId, "VolumeId.1", volumeId), now)
	if err != nil {
		return nil, err
	}
	described := struct {
		XMLName   xml.Name `xml:"DescribeVolumesResponse"`
		NextToken string   `xml:"nextToken"`
		Volumes   []struct {
			VolumeId string        `xml:"volumeId"`
			Size     int64         `xml:"size"`
			Tags     []cloudAwsTag `xml:"tagSet>item"`
		} `xml:"volumeSet>item"`
	}{}
	if err := xml.Unmarshal(answer, &described); err != nil || described.NextToken != "" {
		return nil, fmt.Errorf("%w: not one page of volumes", errCloudAwsResponse)
	}
	volumes := []*cloudAwsVolume{}
	for _, volume := range described.Volumes {
		if !cloudAwsVolumeIdPattern.MatchString(volume.VolumeId) || volume.Size < 1 || !cloudAwsTagged(volume.Tags, stackId) ||
			(volumeId != "" && volume.VolumeId != volumeId) ||
			slices.ContainsFunc(volumes, func(seen *cloudAwsVolume) bool { return seen.volumeId == volume.VolumeId }) {
			return nil, fmt.Errorf("%w: a volume that is not the stack's", errCloudAwsResponse)
		}
		volumes = append(volumes, &cloudAwsVolume{volumeId: volume.VolumeId, sizeGiB: volume.Size})
	}
	return volumes, nil
}

// Starts, stops or terminates (action: StartInstances, StopInstances, TerminateInstances) the one instance, refusing an
// answer that names another.
func cloudAwsInstanceAct(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, action string, instanceId string, now time.Time) error {
	if !slices.Contains([]string{"StartInstances", "StopInstances", "TerminateInstances"}, action) ||
		!cloudAwsInstanceIdPattern.MatchString(instanceId) {
		return errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, action,
		url.Values{"InstanceId.1": {instanceId}}, now)
	if err != nil {
		return err
	}
	acted := struct {
		XMLName   xml.Name
		Instances []struct {
			InstanceId string `xml:"instanceId"`
		} `xml:"instancesSet>item"`
	}{}
	if err := xml.Unmarshal(answer, &acted); err != nil || acted.XMLName.Local != action+"Response" ||
		len(acted.Instances) != 1 || acted.Instances[0].InstanceId != instanceId {
		return fmt.Errorf("%w: not the instance's %s", errCloudAwsResponse, action)
	}
	return nil
}

// Whether an EC2 answer is true, as ModifyInstanceAttribute's and DeleteVolume's are.
func cloudAwsReturnedTrue(answer []byte, response string) bool {
	returned := struct {
		XMLName xml.Name
		Return  string `xml:"return"`
	}{}
	return xml.Unmarshal(answer, &returned) == nil && returned.XMLName.Local == response && returned.Return == "true"
}

// Moves the stopped instance to instanceType, which the role's ec2:Attribute/InstanceType condition allows.
func cloudAwsModifyInstanceType(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, instanceId string, instanceType string, now time.Time) error {
	if !cloudAwsInstanceIdPattern.MatchString(instanceId) || instanceType == "" {
		return errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "ModifyInstanceAttribute",
		url.Values{"InstanceId": {instanceId}, "InstanceType.Value": {instanceType}}, now)
	if err != nil {
		return err
	}
	if !cloudAwsReturnedTrue(answer, "ModifyInstanceAttributeResponse") {
		return fmt.Errorf("%w: the instance type was not changed", errCloudAwsResponse)
	}
	return nil
}

// Grows the volume to sizeGiB.
func cloudAwsModifyVolume(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, volumeId string, sizeGiB int64, now time.Time) error {
	if !cloudAwsVolumeIdPattern.MatchString(volumeId) || sizeGiB < 1 {
		return errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "ModifyVolume",
		url.Values{"VolumeId": {volumeId}, "Size": {strconv.FormatInt(sizeGiB, 10)}}, now)
	if err != nil {
		return err
	}
	modified := struct {
		XMLName    xml.Name `xml:"ModifyVolumeResponse"`
		VolumeId   string   `xml:"volumeModification>volumeId"`
		TargetSize int64    `xml:"volumeModification>targetSize"`
	}{}
	if err := xml.Unmarshal(answer, &modified); err != nil || modified.VolumeId != volumeId || modified.TargetSize != sizeGiB {
		return fmt.Errorf("%w: not the volume's modification", errCloudAwsResponse)
	}
	return nil
}

// Deletes the detached volume.
func cloudAwsDeleteVolume(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, volumeId string, now time.Time) error {
	if !cloudAwsVolumeIdPattern.MatchString(volumeId) {
		return errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "DeleteVolume",
		url.Values{"VolumeId": {volumeId}}, now)
	if err != nil {
		return err
	}
	if !cloudAwsReturnedTrue(answer, "DeleteVolumeResponse") {
		return fmt.Errorf("%w: the volume was not deleted", errCloudAwsResponse)
	}
	return nil
}

// Whether AWS answered that the resource is already gone: an instance, a volume or a trust anchor.
func cloudAwsIsNotFound(err error) bool {
	statusError := &cloudAwsStatusError{}
	return errors.As(err, &statusError) &&
		slices.Contains([]string{"InvalidInstanceID.NotFound", "InvalidVolume.NotFound", "ResourceNotFoundException"}, statusError.code)
}
