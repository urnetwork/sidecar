//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Deleting an AWS stack whole (cloud_erase.go's halves), under the role that the template gives this device.
//
//	paid  the instance is terminated, which takes its own disk and its address along, and then the data volume, which the
//	      template keeps on every other way out so that nobody loses it by accident. What goes is what the record names, or
//	      what CloudFormation itself tagged as this stack's: a copy that a person made of a volume, its tags with it, stays
//	rest  the trust anchors and small stacks of the person's other devices, then DeleteStack for the stack itself, in this
//	      device's own name: CloudFormation then deletes the network, the group, the launch template, the profile and the
//	      anchor. The template keeps the role out of that, so that this device can watch until AWS says DELETE_COMPLETE.
//	      Last the role deletes the policy inside it and then itself. AWS may refuse that second step, since the policy that
//	      allowed it is gone: what is left then is an empty role that nobody can use and nobody pays for, and it is told
//
// AWS's documents, read on 2026-12-27: DeleteStack and DescribeStacks (a deleted stack answers by its id alone),
// DescribeStackResources, the DeletionPolicy attribute, resource tags, DeleteRolePolicy, DeleteRole.

package sidecar

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	// IAM is one service for all regions, whose signatures name this one.
	cloudAwsServiceIam = "iam"
	cloudAwsIamRegion  = "us-east-1"
	cloudAwsIamVersion = "2010-05-08"
	// The name of the policy inside the devices' role, as the template gives it.
	cloudAwsRolePolicyName = "stack"
	// What CloudFormation tags everything it makes with, which nobody else can write and no copy of a volume carries.
	cloudAwsStackNameTag = "aws:cloudformation:stack-name"
	// How often AWS is asked to delete a stack that it answered it couldn't: a network interface may take minutes to go.
	cloudAwsDeleteStackTryCount = 3
)

// A stack's unique id, by which AWS answers for it also once it is deleted.
var cloudAwsStackArnPattern = &lazyRegexp{expression: `^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack/ur-[0-9a-f-]+/[0-9a-f-]+$`}

// The AWS part's session, region and stack.
type cloudAwsErase struct {
	adapter *cloudAwsAdapter
	stack   *CloudStackResources
	session *cloudAwsCredentials
	region  string
	name    string
	// this device's own trust anchor
	anchorArn string
}

// The delete of stack under a session of this device's. CLOUD_SIGN_IN where this device keeps no credential: then it
// can't see whether the person approved the stack in the console without coming back.
func (self *cloudAwsAdapter) erase(ctx context.Context, stack *CloudStackResources) (*cloudAwsErase, error) {
	if stack == nil || stack.Cloud != CloudAws || stack.StackId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "not an AWS stack's resources")
	}
	credential, err := self.args.Credentials.Get(stack.StackId)
	if err != nil {
		return nil, err
	}
	if credential == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "this device can't see whether the stack was made: open Return to the app in its outputs, or delete it in the AWS console")
	}
	if credential.Region != stack.Region || stack.Account != "" && credential.Account != stack.Account {
		return nil, cloudRefusal(CloudCodeInvalid, "the stack's resources are not those of the kept credential")
	}
	session, _, err := self.session(ctx, stack.StackId)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	return &cloudAwsErase{adapter: self, stack: stack, session: session, region: credential.Region,
		name: cloudAwsStackName(stack.StackId), anchorArn: credential.Identifiers[cloudAwsNameTrustAnchor]}, nil
}

// See CloudStackEraser.
func (self *cloudAwsAdapter) ErasePaid(ctx context.Context, stack *CloudStackResources) error {
	erase, err := self.erase(ctx, stack)
	if err != nil {
		return err
	}
	if err := erase.each(ctx, "DescribeInstances", cloudAwsNameInstance, "TerminateInstances"); err != nil {
		return cloudAwsRefusal(err)
	}
	return cloudAwsRefusal(erase.each(ctx, "DescribeVolumes", cloudAwsNameVolume, "DeleteVolume"))
}

// See CloudStackEraser.
func (self *cloudAwsAdapter) EraseRest(ctx context.Context, stack *CloudStackResources, devices []CloudStackDevice) ([]CloudStackPart, error) {
	// a session as new as can be: its trust anchor goes on the way
	self.dropSession(stack)
	erase, err := self.erase(ctx, stack)
	if CloudErrorCode(err) == CloudCodeAccessRemoved {
		// the stack's own delete takes this device's access away: an earlier run had come that far, or the person has
		// deleted the stack themselves. Nobody here can look, and nothing that costs money is there any more
		parts := []CloudStackPart{{Kind: CloudPartStack, State: CloudPartMaybe}, {Kind: CloudPartAccess, State: CloudPartMaybe}}
		cloudAwsNameParts(stack, parts)
		return parts, nil
	}
	if err != nil {
		return nil, err
	}
	defer self.dropSession(stack)
	for _, device := range devices {
		if len(device.CertificateSha256) < cloudAwsDeviceNameDigits {
			continue
		}
		if err := erase.stackDelete(ctx, erase.name+"-"+device.CertificateSha256[:cloudAwsDeviceNameDigits]); err != nil {
			return nil, erase.restRefusal(err)
		}
	}
	entry, err := cloudAwsDescribeStack(ctx, self.client, self.config, erase.session, erase.region, erase.name, self.now())
	if err != nil {
		return nil, erase.restRefusal(err)
	}
	if entry != nil {
		if err := erase.stackDeleted(ctx, entry.stackId); err != nil {
			return nil, erase.restRefusal(err)
		}
	}
	if err := erase.anchors(ctx); err != nil {
		return nil, erase.restRefusal(err)
	}
	if err := erase.role(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return []CloudStackPart{cloudAwsRolePart(erase.name, CloudPartThere)}, nil
	}
	return nil, nil
}

// How many digits of a device's certificate name the stack and trust anchor that it signed in with.
const cloudAwsDeviceNameDigits = 16

// Forgets the session held for stack.
func (self *cloudAwsAdapter) dropSession(stack *CloudStackResources) {
	if stack == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sessions, stack.StackId)
}

// The refusal of the free half: what is left, that it costs nothing, and where the person can delete it themselves.
func (self *cloudAwsErase) restRefusal(err error) error {
	if errors.Is(err, errCloudAwsAccessRemoved) || errors.Is(err, errCloudAwsLeft) {
		return cloudRefusal(CloudCodeLeft, "the server and its disk are deleted and cost nothing any more. AWS didn't delete the rest: "+
			strings.TrimPrefix(err.Error(), errCloudAwsLeft.Error()+": ")+". Delete the stack "+self.name+" in the AWS console")
	}
	return cloudAwsRefusal(err)
}

var errCloudAwsLeft = errors.New("aws left a part of the stack")

// Calls action of service in this delete's region.
func (self *cloudAwsErase) query(ctx context.Context, service string, action string, parameters url.Values) ([]byte, error) {
	region := self.region
	if service == cloudAwsServiceIam {
		region = cloudAwsIamRegion
	}
	return cloudAwsQuery(ctx, self.adapter.client, self.adapter.config, self.session, service, region, action, parameters, self.adapter.now())
}

// Runs step until it answers true, waiting ErasePollInterval between two runs, ErasePollMaxCount times at most.
func (self *cloudAwsErase) until(ctx context.Context, what string, step func() (bool, error)) error {
	for range self.adapter.config.ErasePollMaxCount {
		done, err := step()
		if err != nil || done {
			return err
		}
		if err := self.adapter.wait(ctx, self.adapter.config.ErasePollInterval); err != nil {
			return err
		}
	}
	return cloudRefusal(CloudCodeConflict, "AWS is still deleting "+what+": delete the server again in a few minutes")
}

// Deletes with action what the stack made of what describe lists, the one that the record names under role among them,
// until AWS lists none of it.
func (self *cloudAwsErase) each(ctx context.Context, describe string, role string, action string) error {
	what := "the server"
	if role == cloudAwsNameVolume {
		what = "its disk"
	}
	asked := map[string]bool{}
	return self.until(ctx, what, func() (bool, error) {
		ids, err := self.owned(ctx, describe, self.stack.Names[role])
		if err != nil || len(ids) == 0 {
			return err == nil, err
		}
		for _, id := range ids {
			if asked[id] {
				continue
			}
			parameter := "InstanceId.1"
			if role == cloudAwsNameVolume {
				parameter = "VolumeId"
			}
			_, err := self.query(ctx, cloudAwsServiceEc2, action, url.Values{parameter: {id}})
			statusError := &cloudAwsStatusError{}
			switch {
			case err == nil || cloudAwsIsNotFound(err):
				asked[id] = true
			case errors.As(err, &statusError) && slices.Contains([]string{"VolumeInUse", "IncorrectInstanceState", "IncorrectState"}, statusError.code):
				// still let go of by the machine that ends
			default:
				return false, err
			}
		}
		return false, nil
	})
}

// The ids of the instances or volumes that AWS lists with this stack's tag, terminated and deleted ones left out, and that
// this stack made: named is the record's, and CloudFormation's own tag names the others.
func (self *cloudAwsErase) owned(ctx context.Context, describe string, named string) ([]string, error) {
	answer, err := self.query(ctx, cloudAwsServiceEc2, describe, cloudAwsStackFilter(self.stack.StackId, "", ""))
	if err != nil {
		return nil, err
	}
	type listed struct {
		InstanceId    string        `xml:"instanceId"`
		InstanceState string        `xml:"instanceState>name"`
		VolumeId      string        `xml:"volumeId"`
		VolumeState   string        `xml:"status"`
		Tags          []cloudAwsTag `xml:"tagSet>item"`
	}
	described := struct {
		XMLName   xml.Name
		NextToken string   `xml:"nextToken"`
		Instances []listed `xml:"reservationSet>item>instancesSet>item"`
		Volumes   []listed `xml:"volumeSet>item"`
	}{}
	if err := xml.Unmarshal(answer, &described); err != nil || described.XMLName.Local != describe+"Response" || described.NextToken != "" {
		return nil, fmt.Errorf("%w: not one page of %s", errCloudAwsResponse, describe)
	}
	ids := []string{}
	for _, item := range slices.Concat(described.Instances, described.Volumes) {
		id, pattern := item.InstanceId, cloudAwsInstanceIdPattern
		if id == "" {
			id, pattern = item.VolumeId, cloudAwsVolumeIdPattern
		}
		if !pattern.MatchString(id) || !cloudAwsTagged(item.Tags, self.stack.StackId) {
			return nil, fmt.Errorf("%w: something that is not the stack's", errCloudAwsResponse)
		}
		isMade := slices.Contains(item.Tags, cloudAwsTag{Key: cloudAwsStackNameTag, Value: self.name})
		if (id == named || isMade) && item.InstanceState != "terminated" && item.VolumeState != "deleted" {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Asks CloudFormation to delete the stack named name or by its id, which it answers alike for one that isn't there. It
// passes over the resources with the logical ids gone, which it accepts for a stack whose delete failed.
func (self *cloudAwsErase) stackDelete(ctx context.Context, name string, gone ...string) error {
	parameters := url.Values{"StackName": {name}}
	for i, logicalId := range gone {
		parameters.Set(fmt.Sprintf("RetainResources.member.%d", i+1), logicalId)
	}
	_, err := self.query(ctx, cloudAwsServiceCloudFormation, "DeleteStack", parameters)
	return err
}

// The logical ids of what ErasePaid has proven gone, which AWS may refuse to delete once more: the tag that allows it is
// gone with the thing itself.
var cloudAwsErasedLogicalIds = []string{"Vm", "Data", "DataAttachment"}

// Deletes the stack with the id arn and waits until AWS says that it is deleted.
func (self *cloudAwsErase) stackDeleted(ctx context.Context, arn string) error {
	if !cloudAwsStackArnPattern.MatchString(arn) {
		return fmt.Errorf("%w: not a stack's id", errCloudAwsResponse)
	}
	if err := self.stackDelete(ctx, arn); err != nil {
		return err
	}
	tries := 1
	gone := []string{}
	return self.until(ctx, "the stack", func() (bool, error) {
		answer, err := self.query(ctx, cloudAwsServiceCloudFormation, "DescribeStacks", url.Values{"StackName": {arn}})
		if err != nil {
			return false, err
		}
		described := struct {
			XMLName xml.Name `xml:"DescribeStacksResponse"`
			Members []struct {
				StackId     string `xml:"StackId"`
				StackStatus string `xml:"StackStatus"`
			} `xml:"DescribeStacksResult>Stacks>member"`
		}{}
		if err := xml.Unmarshal(answer, &described); err != nil || len(described.Members) != 1 || described.Members[0].StackId != arn {
			return false, fmt.Errorf("%w: not the stack's description", errCloudAwsResponse)
		}
		switch described.Members[0].StackStatus {
		case "DELETE_COMPLETE":
			return true, nil
		case "DELETE_FAILED":
			failed, left, err := self.stackFailed(ctx, arn)
			if err != nil {
				return false, err
			}
			for _, logicalId := range failed {
				if !slices.Contains(gone, logicalId) {
					gone = append(gone, logicalId)
				}
			}
			if cloudAwsDeleteStackTryCount <= tries {
				return false, fmt.Errorf("%w: %s", errCloudAwsLeft, strings.Join(left, ", "))
			}
			tries += 1
			return false, self.stackDelete(ctx, arn, gone...)
		}
		return false, nil
	})
}

// What of the stack with the id arn AWS couldn't delete: the logical ids of what is gone all the same, and the kinds and
// ids of everything else.
func (self *cloudAwsErase) stackFailed(ctx context.Context, arn string) (gone []string, left []string, err error) {
	answer, err := self.query(ctx, cloudAwsServiceCloudFormation, "DescribeStackResources", url.Values{"StackName": {arn}})
	if err != nil {
		return nil, nil, err
	}
	described := struct {
		XMLName xml.Name `xml:"DescribeStackResourcesResponse"`
		Members []struct {
			LogicalId string `xml:"LogicalResourceId"`
			Type      string `xml:"ResourceType"`
			Id        string `xml:"PhysicalResourceId"`
			Status    string `xml:"ResourceStatus"`
		} `xml:"DescribeStackResourcesResult>StackResources>member"`
	}{}
	if err := xml.Unmarshal(answer, &described); err != nil {
		return nil, nil, fmt.Errorf("%w: not the stack's resources", errCloudAwsResponse)
	}
	for _, member := range described.Members {
		switch {
		case member.Status != "DELETE_FAILED":
		case slices.Contains(cloudAwsErasedLogicalIds, member.LogicalId):
			gone = append(gone, member.LogicalId)
		default:
			left = append(left, strings.TrimPrefix(member.Type, "AWS::")+" "+member.Id)
		}
	}
	if len(left) == 0 {
		left = []string{"a part of the stack"}
	}
	return gone, left, nil
}

// Deletes the trust anchors that the record names, and this device's own last: the stack's delete took the one that the
// template made, and those that a device added stay with the account otherwise.
func (self *cloudAwsErase) anchors(ctx context.Context) error {
	arns := []string{}
	for role, arn := range self.stack.Names {
		if role == cloudAwsNameTrustAnchor || strings.HasPrefix(role, cloudAwsNameTrustAnchor+"/") {
			arns = append(arns, arn)
		}
	}
	arns = slices.DeleteFunc(arns, func(arn string) bool { return arn == "" || arn == self.anchorArn })
	slices.Sort(arns)
	if self.anchorArn != "" {
		arns = append(arns, self.anchorArn)
	}
	for _, arn := range slices.Compact(arns) {
		_, err := cloudAwsDeleteTrustAnchor(ctx, self.adapter.client, self.adapter.config, self.session, self.region, arn, self.adapter.now())
		if err != nil && !cloudAwsIsNotFound(err) {
			return err
		}
	}
	return nil
}

// Deletes the policy inside the devices' role and then the role, by that role's own session.
func (self *cloudAwsErase) role(ctx context.Context) error {
	role := url.Values{"RoleName": {cloudAwsRoleName(self.name)}}
	policy := url.Values{"RoleName": role["RoleName"], "PolicyName": {cloudAwsRolePolicyName}}
	if _, err := self.query(ctx, cloudAwsServiceIam, "DeleteRolePolicy", policy); err != nil && !cloudAwsIsNoEntity(err) {
		return err
	}
	if _, err := self.query(ctx, cloudAwsServiceIam, "DeleteRole", role); err != nil && !cloudAwsIsNoEntity(err) {
		return err
	}
	return nil
}

// Whether IAM answered that there is no such role or policy.
func cloudAwsIsNoEntity(err error) bool {
	statusError := &cloudAwsStatusError{}
	return errors.As(err, &statusError) && statusError.status == http.StatusNotFound && statusError.code == "NoSuchEntity"
}
