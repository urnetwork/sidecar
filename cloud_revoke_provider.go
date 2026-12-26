//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Verifies the public identities already named by a stack. Neither provider needs listing permissions.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// A Google provider id contains only a prefix of its fingerprint. Before deleting, check the entire certificate and
// refuse a provider that would take another identity with it. An authenticated absence is the only negative answer.
func (self *CloudGcpAdapter) cloudIdentityPresent(ctx context.Context, resources *CloudStackResources, digest string) (bool, error) {
	id, err := cloudGcpProviderId(digest)
	if err != nil {
		return false, err
	}
	present := false
	err = self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		path := stack.poolPath() + "/providers/" + url.PathEscape(id)
		answer := &struct {
			Name string `json:"name"`
			X509 struct {
				TrustStore struct {
					TrustAnchors []struct {
						PemCertificate string `json:"pemCertificate"`
					} `json:"trustAnchors"`
				} `json:"trustStore"`
			} `json:"x509"`
		}{}
		err := self.api.call(ctx, token, http.MethodGet, CloudGcpServiceIam, path, nil, answer)
		if errors.Is(err, errCloudGcpNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		anchors := answer.X509.TrustStore.TrustAnchors
		if len(anchors) != 1 || answer.Name != stack.poolResource()+"/providers/"+id && answer.Name != strings.TrimPrefix(path, "/v1/") {
			return ErrCloudStackUnreadable
		}
		block, rest := pem.Decode([]byte(anchors[0].PemCertificate))
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return ErrCloudStackUnreadable
		}
		hash := sha256.Sum256(block.Bytes)
		if hex.EncodeToString(hash[:]) != digest {
			return ErrCloudStackUnreadable
		}
		present = true
		return nil
	})
	return present, err
}

// The creator's trust anchor has a fixed role. Every subsequent anchor is keyed by its entire SHA-256.
func cloudAwsAnchorRole(record *CloudStackRecord, device CloudStackDevice) string {
	role := cloudAwsNameTrustAnchor + "/" + device.CertificateSha256
	if device.SidecarId == record.CreatorSidecarId && record.Resources.Names[role] == "" {
		return cloudAwsNameTrustAnchor
	}
	return role
}

// The complete map must name exactly one anchor for each known fingerprint, in this stack's account and region.
func cloudAwsCheckAnchorNames(record *CloudStackRecord, credential *CloudCredential, own string) error {
	resources := record.Resources
	if resources.Names[cloudAwsNameStack] != cloudAwsStackName(record.StackId) {
		return ErrCloudStackUnreadable
	}
	seen := map[string]bool{}
	roles := map[string]bool{}
	for _, device := range record.Devices {
		role := cloudAwsAnchorRole(record, device)
		arn := resources.Names[role]
		match := cloudAwsTrustAnchorArnPattern.FindStringSubmatch(arn)
		if match == nil || match[1] != resources.Region || match[2] != resources.Account || seen[arn] {
			return ErrCloudStackUnreadable
		}
		if own == device.CertificateSha256 && arn != credential.Identifiers[cloudAwsNameTrustAnchor] {
			return cloudSignInAgain()
		}
		seen[arn] = true
		roles[role] = true
	}
	for role := range resources.Names {
		if (role == cloudAwsNameTrustAnchor || strings.HasPrefix(role, cloudAwsNameTrustAnchor+"/")) && !roles[role] {
			return ErrCloudStackUnreadable
		}
	}
	return nil
}

// Checks the exact recorded anchor. A missing ARN, a different account, or a changed certificate is not absence.
func (self *cloudAwsAdapter) cloudIdentityPresent(ctx context.Context, stack *CloudStackResources, digest string) (bool, error) {
	if stack == nil || stack.Names[cloudAwsNameStack] != cloudAwsStackName(stack.StackId) || !cloudCertificateDigest(digest) {
		return false, ErrCloudStackUnreadable
	}
	arn := stack.Names[cloudAwsNameTrustAnchor+"/"+digest]
	if arn == "" {
		arn = stack.Names[cloudAwsNameTrustAnchor]
	}
	match := cloudAwsTrustAnchorArnPattern.FindStringSubmatch(arn)
	if match == nil || match[1] != stack.Region || match[2] != stack.Account {
		return false, ErrCloudStackUnreadable
	}
	session, _, err := self.resourceSession(ctx, stack, cloudAwsNameStack)
	if err != nil {
		return false, err
	}
	anchor, err := cloudAwsGetTrustAnchor(ctx, self.client, self.config, session, stack.Region, arn, self.now())
	if cloudAwsIsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, cloudAwsRefusal(err)
	}
	if anchor.certificateSha256 != digest {
		return false, ErrCloudStackUnreadable
	}
	return true, nil
}

// Keeps every fingerprint the current device added. A conflict or a different owner refuses the grant. New-stack
// sign-in and console create have no live resource yet. Their first successful create records the same identity.
func (self *CloudWizard) recordCloudDevice(ctx context.Context, credential *CloudCredential) error {
	if credential == nil || credential.StackId == (Id{}) {
		return nil
	}
	read, err := self.args.Stacks.Read(ctx, credential.StackId)
	if err != nil {
		return err
	}
	if read == nil || read.Record == nil || read.Record.Resources == nil {
		return ctx.Err()
	}
	record := cloneCloudStackRecord(read.Record)
	resources := record.Resources
	if read.StackId != record.StackId || record.StackId != credential.StackId || resources.StackId != record.StackId || resources.Cloud != credential.Cloud || record.Cloud != credential.Cloud ||
		resources.Account != credential.Account || resources.Region != record.Region || credential.Region != "" && credential.Region != record.Region {
		return ErrCloudStackUnreadable
	}
	sidecarId, err := self.network.cloudWizardSidecarId()
	if err != nil {
		return err
	}
	identity, err := self.args.Keyring.Identity(credential.StackId, sidecarId, false)
	if err != nil {
		return cloudSignInAgain()
	}
	device := CloudStackDevice{SidecarId: sidecarId, CertificateSha256: identity.CertificateSha256}
	for _, known := range record.Devices {
		if known.CertificateSha256 == device.CertificateSha256 {
			if known.SidecarId != device.SidecarId {
				return ErrCloudStackUnreadable
			}
			if record.Cloud == CloudAws && resources.Names[cloudAwsAnchorRole(record, known)] != credential.Identifiers[cloudAwsNameTrustAnchor] {
				return ErrCloudStackUnreadable
			}
			return ctx.Err()
		}
	}
	if record.Cloud == CloudAws {
		arn := credential.Identifiers[cloudAwsNameTrustAnchor]
		match := cloudAwsTrustAnchorArnPattern.FindStringSubmatch(arn)
		if match == nil || match[1] != resources.Region || match[2] != resources.Account {
			return ErrCloudStackUnreadable
		}
		for _, name := range resources.Names {
			if name == arn {
				return ErrCloudStackUnreadable
			}
		}
		resources.Names[cloudAwsNameTrustAnchor+"/"+device.CertificateSha256] = arn
	}
	record.Devices = append(record.Devices, device)
	if err := record.check(read.StackId, self.settings); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	_, err = self.args.Stacks.Write(ctx, read, record)
	return err
}
