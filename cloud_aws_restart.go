//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// New boot values for an AWS VM: a new invite where the VM did not enroll before its first one lapsed, and an enclave's
// B, nonce and invite where it restarts as its next incarnation (DESIGN-COMPUTE.md §11.3's kept credential, §11.7's
// fresh boot; QD-1542, QD-1840). EC2 changes an instance's user data only while the instance is stopped, and the
// stack's role lets the kept credential do so for its own instance (ec2:Attribute/UserData, the template's
// AttributeConditioned), so the device stops the VM, writes the user data and starts it, and the VM reads the new values
// at that boot. No console and no stack update takes part, and CloudFormation makes nothing new: the VM and its disks
// stay. Where a stack's role lacks the statement, the design leaves a stack update in the person's console, which no
// link of AWS's fills in, so the wizard says to make the stack again.
//
// The user data is read back before it is written, so a replaced invite changes its own line alone and B and the nonce
// stay what the VM's evidence answers, as Google Cloud's changes one metadata item. What is read holds the invite
// before, which goes no further than this file.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The parts of an enclave's user data: its three lines and what follows the last newline.
const cloudAwsEnclaveUserDataPartCount = 4

// See CloudInviteReplacer. A VM cut off between its stop and its start is stopped with the new invite in its user data:
// the wizard starts it when create goes on (cloudCreateRun.startStopped).
func (self *cloudAwsAdapter) ReplaceInvite(ctx context.Context, stack *CloudStackResources, invite string) error {
	if !cloudAwsInvitePattern.MatchString(invite) {
		return cloudRefusal(CloudCodeInvalid, "the invite is not one line of printable text")
	}
	return self.rewriteUserData(ctx, stack, func(current []byte) ([]byte, error) {
		return cloudAwsInviteUserData(current, invite)
	})
}

// The user data current with its invite replaced: a cloud indexer's is the invite itself; an enclave's three lines keep
// B's and the nonce's. Three lines of another form are refused, since the measured guest would refuse them too.
func cloudAwsInviteUserData(current []byte, invite string) ([]byte, error) {
	if !bytes.HasPrefix(current, []byte(EnclaveCloudMetadataBootstrap+"=")) {
		return []byte(invite), nil
	}
	parts := bytes.SplitAfter(current, []byte("\n"))
	if len(parts) != cloudAwsEnclaveUserDataPartCount || len(parts[3]) != 0 ||
		!bytes.HasPrefix(parts[1], []byte(EnclaveCloudMetadataNonce+"=")) ||
		!bytes.HasPrefix(parts[2], []byte(EnclaveCloudMetadataInvite+"=")) {
		return nil, cloudRefusal(CloudCodeInvalid, "the enclave's user data is not the wizard's three lines: delete the stack and create it again")
	}
	return slices.Concat(parts[0], parts[1], []byte(EnclaveCloudMetadataInvite+"="+invite+"\n")), nil
}

// See CloudVmRestarter: the enclave's three lines written whole while the VM is stopped (QD-1840). A VM whose user data
// was not an enclave's is no enclave's VM.
func (self *cloudAwsAdapter) RestartVm(ctx context.Context, stack *CloudStackResources, boot *CloudVmBoot) error {
	if boot == nil || len(boot.Bootstrap) == 0 || len(boot.Nonce) != cloudAwsNonceByteCount || !cloudAwsInvitePattern.MatchString(boot.Invite) {
		return cloudRefusal(CloudCodeInvalid, "an enclave boots with B, the device's nonce and an invite of one line")
	}
	encoding := base64.RawURLEncoding
	next := []byte(EnclaveCloudMetadataBootstrap + "=" + encoding.EncodeToString(boot.Bootstrap) + "\n" +
		EnclaveCloudMetadataNonce + "=" + encoding.EncodeToString(boot.Nonce) + "\n" + EnclaveCloudMetadataInvite + "=" + boot.Invite + "\n")
	return self.rewriteUserData(ctx, stack, func(current []byte) ([]byte, error) {
		if !bytes.HasPrefix(current, []byte(EnclaveCloudMetadataBootstrap+"=")) {
			return nil, cloudRefusal(CloudCodeInvalid, "the stack's VM is no enclave's")
		}
		return next, nil
	})
}

// Stops the stack's VM, writes change's answer over its user data and starts it again.
func (self *cloudAwsAdapter) rewriteUserData(ctx context.Context, stack *CloudStackResources, change func(current []byte) ([]byte, error)) error {
	if !self.config.AttributeConditioned {
		return cloudRefusal(CloudCodeEnroll, "this stack's role lets no device change what its VM boots with: delete the stack and create it again")
	}
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	current, err := cloudAwsUserData(ctx, self.client, self.config, session, stack.Region, instanceId, self.now())
	if err != nil {
		return cloudAwsRefusal(err)
	}
	defer clear(current)
	next, err := change(current)
	if err != nil {
		return err
	}
	defer clear(next)
	if err := self.stopAndWait(ctx, stack, session, instanceId); err != nil {
		return cloudAwsRefusal(err)
	}
	if err := cloudAwsModifyUserData(ctx, self.client, self.config, session, stack.Region, instanceId, next, self.now()); err != nil {
		return cloudAwsRefusal(err)
	}
	return cloudAwsRefusal(cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "StartInstances", instanceId, self.now()))
}

// Stops the VM and waits until EC2 says it is stopped, reading its state every StopPollInterval for StopWaitTimeout.
func (self *cloudAwsAdapter) stopAndWait(ctx context.Context, stack *CloudStackResources, session *cloudAwsCredentials, instanceId string) error {
	deadline := self.now().Add(self.config.StopWaitTimeout)
	asked := false
	for {
		instances, err := cloudAwsDescribeInstances(ctx, self.client, self.config, session, stack.Region, stack.StackId, instanceId, self.now())
		if err != nil {
			return err
		}
		if len(instances) != 1 {
			return cloudRefusal(CloudCodeInvalid, "the stack's VM is gone")
		}
		if instances[0].state == "stopped" {
			return nil
		}
		if !asked && instances[0].state != "stopping" {
			if err := cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "StopInstances", instanceId, self.now()); err != nil {
				return err
			}
			asked = true
			continue
		}
		if !self.now().Before(deadline) {
			return cloudRefusal(CloudCodeConflict, "AWS did not stop the VM in time")
		}
		if err := self.wait(ctx, self.config.StopPollInterval); err != nil {
			return err
		}
	}
}

// Waits delay on real time, or until ctx ends: an adapter's wait where its host gives none.
func cloudAwsWait(ctx context.Context, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-RealClock{}.After(delay):
		return nil
	}
}

// The instance's user data, decoded. It holds an invite: the caller clears it.
func cloudAwsUserData(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, instanceId string, now time.Time) ([]byte, error) {
	if !cloudAwsInstanceIdPattern.MatchString(instanceId) {
		return nil, errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "DescribeInstanceAttribute",
		url.Values{"InstanceId": {instanceId}, "Attribute": {"userData"}}, now)
	if err != nil {
		return nil, err
	}
	defer clear(answer)
	described := struct {
		XMLName    xml.Name `xml:"DescribeInstanceAttributeResponse"`
		InstanceId string   `xml:"instanceId"`
		UserData   string   `xml:"userData>value"`
	}{}
	if err := xml.Unmarshal(answer, &described); err != nil || described.InstanceId != instanceId {
		return nil, fmt.Errorf("%w: not this instance's user data", errCloudAwsResponse)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(described.UserData), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: user data that is not base64", errCloudAwsResponse)
	}
	return decoded, nil
}

// Writes the stopped instance's user data, which the role's ec2:Attribute/UserData condition allows.
func cloudAwsModifyUserData(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, instanceId string, userData []byte, now time.Time) error {
	if !cloudAwsInstanceIdPattern.MatchString(instanceId) || len(userData) == 0 {
		return errCloudAwsSettings
	}
	answer, err := cloudAwsQuery(ctx, client, settings, credentials, cloudAwsServiceEc2, region, "ModifyInstanceAttribute",
		url.Values{"InstanceId": {instanceId}, "UserData.Value": {base64.StdEncoding.EncodeToString(userData)}}, now)
	if err != nil {
		return err
	}
	if !cloudAwsReturnedTrue(answer, "ModifyInstanceAttributeResponse") {
		return fmt.Errorf("%w: the user data was not changed", errCloudAwsResponse)
	}
	return nil
}
