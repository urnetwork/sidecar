//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The fake AWS's deletion of a whole stack, as AWS's documents describe it (cloud_aws_erase.go names them): DeleteStack
// answers at once and works on; a deleted stack answers DescribeStacks by its id alone; what the template retains stays; a
// resource that can't go makes the stack DELETE_FAILED, and a DeleteStack that passes over it goes on; a role with a
// policy in it isn't deleted.

package sidecartest

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The parts of a stack that DeleteStack deletes, by the template's logical ids, with AWS's kind of each. The role and the
// data volume are retained.
var fakeAwsStackParts = map[string]string{
	"DataAttachment": "AWS::EC2::VolumeAttachment", "Vm": "AWS::EC2::Instance", "Launch": "AWS::EC2::LaunchTemplate",
	"EgressOnly": "AWS::EC2::SecurityGroup", "SubnetRoutes": "AWS::EC2::SubnetRouteTableAssociation", "Egress": "AWS::EC2::Route",
	"Routes": "AWS::EC2::RouteTable", "GatewayAttachment": "AWS::EC2::VPCGatewayAttachment", "Gateway": "AWS::EC2::InternetGateway",
	"Subnet": "AWS::EC2::Subnet", "Network": "AWS::EC2::VPC", "Profile": "AWS::RolesAnywhere::Profile", "Anchor": "AWS::RolesAnywhere::TrustAnchor",
}

// What the fake holds of deletions. The zero value refuses nothing.
type fakeAwsErase struct {
	// each stack's parts that are still there, by stack id; a stack with no row has them all
	parts map[string]map[string]bool
	// how often each logical id's delete fails
	failures map[string]int
	// the looks a DELETE_IN_PROGRESS stack or a terminating instance still takes to end
	slowness int
	looks    map[string]int
	// the roles whose policy is deleted
	bare map[string]bool
	// refuses DeleteRole once the policy that allowed it is gone, as AWS may
	refusesRole bool
	// what a person made with the stack's own tag, which carries none of CloudFormation's
	copies map[string]bool
}

// Makes the next failCount deletes of the stack's part logicalId fail.
func (self *FakeAws) FailStackPart(logicalId string, failCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.erase.failures == nil {
		self.erase.failures = map[string]int{}
	}
	self.erase.failures[logicalId] = failCount
}

// Lets every deletion take lookCount looks to end.
func (self *FakeAws) SlowDeletes(lookCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.erase.slowness = lookCount
}

// Refuses to delete a role by its own session once its policy is gone.
func (self *FakeAws) RefuseRoleDelete() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.erase.refusesRole = true
}

// The person makes a volume of their own from the stack's, its tags with it. It answers the new volume's id.
func (self *FakeAws) CopyVolumeInConsole(stackId sidecar.Id) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil || self.volumes[stack.volumeId] == nil {
		return ""
	}
	copied := *self.volumes[stack.volumeId]
	copied.id, copied.attached = "vol-"+fakeAwsHex(9)[:17], false
	self.volumes[copied.id] = &copied
	if self.erase.copies == nil {
		self.erase.copies = map[string]bool{}
	}
	self.erase.copies[copied.id] = true
	return copied.id
}

// The person deletes the whole stack in the console, with an administrator's rights: what the template retains stays.
func (self *FakeAws) DeleteStackInConsole(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stack := self.stackWithLock(stackId); stack != nil {
		for logicalId := range fakeAwsStackParts {
			self.deletePartWithLock(stack, logicalId)
		}
		stack.status = "DELETE_COMPLETE"
	}
}

// What still stands of the stack in the account, by name: its parts, "Role", "Data", and every volume, instance and trust
// anchor with its tag. Empty is a stack that is gone whole.
func (self *FakeAws) Standing(stackId sidecar.Id) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	if stack := self.stackWithLock(stackId); stack != nil {
		if stack.status != "DELETE_COMPLETE" {
			names = slices.Collect(maps.Keys(self.partsWithLock(stack)))
		}
		if self.roles[stack.roleArn] != nil {
			names = append(names, "Role")
		}
		if self.volumes[stack.volumeId] != nil {
			names = append(names, "Data")
		}
	}
	tag := stackId.String()
	for id, instance := range self.instances {
		if instance.stackTag == tag && instance.state != "terminated" {
			names = append(names, id)
		}
	}
	for id, volume := range self.volumes {
		if volume.stackTag == tag {
			names = append(names, id)
		}
	}
	for arn, anchor := range self.anchors {
		if anchor.stackTag == tag {
			names = append(names, arn)
		}
	}
	slices.Sort(names)
	return names
}

// The logical ids of stack that are still there.
func (self *FakeAws) partsWithLock(stack *fakeAwsStack) map[string]bool {
	if self.erase.parts == nil {
		self.erase.parts = map[string]map[string]bool{}
	}
	if self.erase.parts[stack.arn] == nil {
		parts := map[string]bool{}
		for logicalId := range fakeAwsStackParts {
			parts[logicalId] = true
		}
		self.erase.parts[stack.arn] = parts
	}
	return self.erase.parts[stack.arn]
}

// Deletes one part of stack.
func (self *FakeAws) deletePartWithLock(stack *fakeAwsStack, logicalId string) {
	delete(self.partsWithLock(stack), logicalId)
	switch logicalId {
	case "Vm":
		if instance := self.instances[stack.instanceId]; instance != nil {
			instance.state = "terminated"
		}
	case "DataAttachment":
		if volume := self.volumes[stack.volumeId]; volume != nil {
			volume.attached = false
		}
	case "Profile":
		delete(self.profiles, stack.profileArn)
	case "Anchor":
		delete(self.anchors, stack.anchorArn)
	}
}

// Whether what id names has been looked at often enough to be over.
func (self *FakeAws) isOverWithLock(id string) bool {
	if self.erase.looks == nil {
		self.erase.looks = map[string]int{}
	}
	self.erase.looks[id] += 1
	return self.erase.slowness < self.erase.looks[id]
}

// An EC2 tag set of what id names: the stack's tag, and CloudFormation's own on what it made.
func (self *FakeAws) tagSetWithLock(id string, tag string) string {
	set := fakeAwsTagSet(tag)
	if self.erase.copies[id] {
		return set
	}
	return strings.Replace(set, `</tagSet>`, `<item><key>aws:cloudformation:stack-name</key><value>ur-`+tag+`</value></item></tagSet>`, 1)
}

// CloudFormation's DeleteStack, DescribeStackResources, and DescribeStacks by a stack's id, under role; ok is false for any
// other action.
func (self *FakeAws) cloudFormationEraseWithLock(form url.Values, role *fakeAwsRole, region string) (answer string, status int, code string, ok bool) {
	action, name := form.Get("Action"), form.Get("StackName")
	var stack *fakeAwsStack
	for _, candidate := range self.stacks {
		if candidate.region == region && (candidate.arn == name || candidate.name == name && candidate.status != "DELETE_COMPLETE") {
			stack = candidate
		}
	}
	plain := name
	if rest, isArn := strings.CutPrefix(name, "arn:aws:cloudformation:"+region+":"+fakeAwsAccount+":stack/"); isArn {
		plain, _, _ = strings.Cut(rest, "/")
	}
	isOwn := plain == role.stackName
	switch action {
	case "DescribeStacks":
		if !isOwn || plain == name {
			return "", 0, "", false
		}
		if stack == nil {
			return "", http.StatusBadRequest, "ValidationError", true
		}
		if stack.status == "DELETE_IN_PROGRESS" && self.isOverWithLock(stack.arn) {
			self.endDeleteWithLock(stack)
		}
		return fakeAwsDescribedStack(stack), http.StatusOK, "", true
	case "DescribeStackResources":
		if !isOwn || stack == nil {
			return "", http.StatusForbidden, "AccessDenied", true
		}
		members := ""
		for logicalId, kind := range fakeAwsStackParts {
			state := "DELETE_COMPLETE"
			if self.partsWithLock(stack)[logicalId] {
				state = "DELETE_FAILED"
			}
			members += fmt.Sprintf(`<member><LogicalResourceId>%s</LogicalResourceId><PhysicalResourceId>%s-1</PhysicalResourceId><ResourceType>%s</ResourceType><ResourceStatus>%s</ResourceStatus></member>`,
				logicalId, strings.ToLower(logicalId), kind, state)
		}
		return `<DescribeStackResourcesResponse><DescribeStackResourcesResult><StackResources>` + members +
			`</StackResources></DescribeStackResourcesResult></DescribeStackResourcesResponse>`, http.StatusOK, "", true
	case "DeleteStack":
		if !isOwn && !strings.HasPrefix(plain, role.stackName+"-") {
			return "", http.StatusForbidden, "AccessDenied", true
		}
		if stack != nil && stack.status != "DELETE_COMPLETE" {
			for i := 1; form.Get(fmt.Sprintf("RetainResources.member.%d", i)) != ""; i += 1 {
				if stack.status != "DELETE_FAILED" {
					return "", http.StatusBadRequest, "ValidationError", true
				}
				delete(self.partsWithLock(stack), form.Get(fmt.Sprintf("RetainResources.member.%d", i)))
			}
			stack.status = "DELETE_IN_PROGRESS"
		}
		return `<DeleteStackResponse><ResponseMetadata/></DeleteStackResponse>`, http.StatusOK, "", true
	}
	return "", 0, "", false
}

// Ends a stack's deletion: each part that is there goes, or fails.
func (self *FakeAws) endDeleteWithLock(stack *fakeAwsStack) {
	stack.status = "DELETE_COMPLETE"
	for _, logicalId := range slices.Collect(maps.Keys(self.partsWithLock(stack))) {
		if 0 < self.erase.failures[logicalId] {
			self.erase.failures[logicalId] -= 1
			stack.status = "DELETE_FAILED"
			continue
		}
		self.deletePartWithLock(stack, logicalId)
	}
}

// One IAM action under role: the role's own policy and the role itself.
func (self *FakeAws) iamWithLock(form url.Values, role *fakeAwsRole, call *FakeAwsCall) (string, int, string) {
	action, name := form.Get("Action"), form.Get("RoleName")
	call.Resource = name
	if name != role.stackName+"-devices" || form.Get("Version") != "2010-05-08" {
		return "", http.StatusForbidden, "AccessDenied"
	}
	if self.erase.bare == nil {
		self.erase.bare = map[string]bool{}
	}
	switch action {
	case "DeleteRolePolicy":
		if form.Get("PolicyName") != "stack" || self.erase.bare[role.arn] {
			return "", http.StatusNotFound, "NoSuchEntity"
		}
		self.erase.bare[role.arn] = true
		return `<DeleteRolePolicyResponse><ResponseMetadata/></DeleteRolePolicyResponse>`, http.StatusOK, ""
	case "DeleteRole":
		if !self.erase.bare[role.arn] {
			return "", http.StatusConflict, "DeleteConflict"
		}
		if self.erase.refusesRole {
			return "", http.StatusForbidden, "AccessDenied"
		}
		delete(self.roles, role.arn)
		return `<DeleteRoleResponse><ResponseMetadata/></DeleteRoleResponse>`, http.StatusOK, ""
	}
	return "", http.StatusForbidden, "AccessDenied"
}
