//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack's IAM (DESIGN-COMPUTE.md §11.3's kept credential and its scope, D-ENC-21; STORAGE-814 T66), made under the
// setup token:
//
//	services   compute, iam, sts, iamcredentials and cloudbilling enabled on the project
//	account    a service account of the stack's own, which the kept credential impersonates and nothing else uses
//	roles      a custom role bound on the stack's VM and data disk themselves (compute.instances.get, start, stop,
//	           setMachineType, delete, getSerialPortOutput and setMetadata, QD-1542; compute.disks.get, resize and
//	           delete); a tiny project role for compute.zoneOperations.get, to follow its operations; and a role on the
//	           pool's providers (get, create, update, delete), bound with an IAM condition on the stack's pool where
//	           CloudGcpSettings.ProviderRoleConditioned holds, else unconditioned, every provider in the project
//	           (vendor detail 4). A refused condition is an error, never a silent widening: the setting decides
//	pool       a workload identity pool of the stack's own, holding one X.509 provider per device whose trust store
//	           is that device's stack CA alone, since a store takes three anchors at most and no CA serves two devices;
//	           the pool's principals may impersonate the account (roles/iam.workloadIdentityUser)
//
// A rerun makes nothing twice: a create that answers 409 is taken as made, and the policies are read, changed in the
// stack's own bindings alone and written back with the etag read. Safe for concurrent use: nothing here keeps state.

package sidecar

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Google's names, identifiers no call dials: the domain its APIs' service ids end in, and the prefix of a workload
// identity pool's principal set.
const (
	cloudGcpServiceDomain      = "googleapis.com"
	cloudGcpPrincipalSetPrefix = "principalSet://iam.googleapis.com/"
)

// The APIs setup enables on the project (§11.3).
func cloudGcpServiceIds() []string {
	ids := []string{}
	for _, name := range []string{"compute", "iam", "sts", "iamcredentials", "cloudbilling"} {
		ids = append(ids, name+"."+cloudGcpServiceDomain)
	}
	return ids
}

// The permissions of the role bound on the stack's VM and disk (§11.3, with setMetadata for a replaced invite).
func cloudGcpInstancePermissions() []string {
	return []string{
		"compute.instances.get",
		"compute.instances.start",
		"compute.instances.stop",
		"compute.instances.setMachineType",
		"compute.instances.delete",
		"compute.instances.getSerialPortOutput",
		"compute.instances.setMetadata",
		"compute.disks.get",
		"compute.disks.resize",
		"compute.disks.delete",
	}
}

// The permissions of the project role: following the stack's zone operations.
func cloudGcpProjectPermissions() []string {
	return []string{"compute.zoneOperations.get"}
}

// The permissions of the role on the stack pool's providers.
func cloudGcpProviderPermissions() []string {
	return []string{
		"iam.workloadIdentityPoolProviders.get",
		"iam.workloadIdentityPoolProviders.create",
		"iam.workloadIdentityPoolProviders.update",
		"iam.workloadIdentityPoolProviders.delete",
	}
}

// One binding of an IAM policy.
type cloudGcpBinding struct {
	Role      string             `json:"role"`
	Members   []string           `json:"members"`
	Condition *cloudGcpCondition `json:"condition,omitempty"`
}

// A binding's IAM condition.
type cloudGcpCondition struct {
	Title      string `json:"title"`
	Expression string `json:"expression"`
}

// An IAM policy, as getIamPolicy answers it and setIamPolicy takes it.
type cloudGcpPolicy struct {
	Version  int               `json:"version,omitempty"`
	Etag     string            `json:"etag,omitempty"`
	Bindings []cloudGcpBinding `json:"bindings"`
}

// The path of a project's IAM resource.
func cloudGcpIamPath(project string, rest string) string {
	return "/v1/projects/" + url.PathEscape(project) + rest
}

// Enables the stack's APIs on its project and waits for them.
func (self *cloudGcpApi) enableServices(ctx context.Context, token []byte, project string) error {
	operation := &cloudGcpLongOperation{}
	body := map[string]any{"serviceIds": cloudGcpServiceIds()}
	path := "/v1/projects/" + url.PathEscape(project) + "/services:batchEnable"
	if err := self.call(ctx, token, http.MethodPost, CloudGcpServiceServiceUsage, path, body, operation); err != nil {
		return err
	}
	return self.waitLongOperation(ctx, token, CloudGcpServiceServiceUsage, "operations/", operation)
}

// The project's number, which workload identity's principals and the STS audience name.
func (self *cloudGcpApi) projectNumber(ctx context.Context, token []byte, project string) (string, error) {
	read := &struct {
		Name      string `json:"name"`
		ProjectId string `json:"projectId"`
	}{}
	path := "/v3/projects/" + url.PathEscape(project)
	if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceResourceManager, path, nil, read); err != nil {
		return "", err
	}
	number, ok := strings.CutPrefix(read.Name, "projects/")
	if !ok || read.ProjectId != project || number == "" {
		return "", fmt.Errorf("%w: the project does not read", errCloudGcpResponse)
	}
	for _, digit := range number {
		if digit < '0' || '9' < digit {
			return "", fmt.Errorf("%w: the project number does not read", errCloudGcpResponse)
		}
	}
	return number, nil
}

// Posts body to path of service, taking a 409 as made.
func (self *cloudGcpApi) createOnce(ctx context.Context, token []byte, service string, path string, body any, out any) error {
	err := self.call(ctx, token, http.MethodPost, service, path, body, out)
	if errors.Is(err, errCloudGcpExists) {
		return nil
	}
	return err
}

// Makes the stack's service account and its three custom roles.
func (self *cloudGcpApi) createAccountAndRoles(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	account := map[string]any{
		"accountId": stack.ServiceAccountId,
		"serviceAccount": map[string]any{
			"displayName": "URnetwork stack " + stack.label(),
			"description": "Impersonated by the devices the stack's pool trusts; acts on the stack alone.",
		},
	}
	if err := self.createOnce(ctx, token, CloudGcpServiceIam, cloudGcpIamPath(stack.Project, "/serviceAccounts"), account,
		nil); err != nil {
		return err
	}
	roles := []struct {
		id          string
		title       string
		permissions []string
	}{
		{id: stack.InstanceRole, title: "URnetwork stack VM and disk", permissions: cloudGcpInstancePermissions()},
		{id: stack.ProjectRole, title: "URnetwork stack operations", permissions: cloudGcpProjectPermissions()},
		{id: stack.ProviderRole, title: "URnetwork stack devices", permissions: cloudGcpProviderPermissions()},
	}
	for _, role := range roles {
		body := map[string]any{
			"roleId": role.id,
			"role": map[string]any{
				"title":               role.title,
				"description":         "URnetwork stack " + stack.label(),
				"includedPermissions": role.permissions,
				"stage":               "GA",
			},
		}
		if err := self.createOnce(ctx, token, CloudGcpServiceIam, cloudGcpIamPath(stack.Project, "/roles"), body,
			nil); err != nil {
			return err
		}
	}
	return nil
}

// A custom role's full name.
func (self *cloudGcpStack) roleName(roleId string) string {
	return "projects/" + self.Project + "/roles/" + roleId
}

// The member the stack's service account is in a binding.
func (self *cloudGcpStack) accountMember() string {
	return "serviceAccount:" + self.ServiceAccountEmail()
}

// Binds the instance role on the stack's VM (resource "instances") or data disk ("disks") to its service account.
func (self *cloudGcpApi) bindResource(ctx context.Context, token []byte, stack *cloudGcpStack, resource string, name string) error {
	body := map[string]any{"policy": cloudGcpPolicy{Bindings: []cloudGcpBinding{{
		Role:    stack.roleName(stack.InstanceRole),
		Members: []string{stack.accountMember()},
	}}}}
	path := cloudGcpComputePath(stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/"+resource+"/"+url.PathEscape(name)+
		"/setIamPolicy")
	return self.call(ctx, token, http.MethodPost, CloudGcpServiceCompute, path, body, nil)
}

// The project bindings the stack adds: its operations role, and its providers role, conditioned on the pool where the
// settings say so.
func (self *cloudGcpApi) projectBindings(stack *cloudGcpStack) []cloudGcpBinding {
	providers := cloudGcpBinding{Role: stack.roleName(stack.ProviderRole), Members: []string{stack.accountMember()}}
	if self.settings.ProviderRoleConditioned {
		providers.Condition = &cloudGcpCondition{
			Title:      "ur-stack " + stack.label(),
			Expression: fmt.Sprintf("resource.name.startsWith(%q)", stack.poolResource()+"/"),
		}
	}
	return []cloudGcpBinding{
		{Role: stack.roleName(stack.ProjectRole), Members: []string{stack.accountMember()}},
		providers,
	}
}

// Writes the project's policy with the stack's bindings set where add holds, or taken out where it does not, keeping
// every other binding as read. Policy version 3, which conditions need.
func (self *cloudGcpApi) bindProject(ctx context.Context, token []byte, stack *cloudGcpStack, add bool) error {
	path := "/v3/projects/" + url.PathEscape(stack.Project)
	policy := &cloudGcpPolicy{}
	options := map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}
	if err := self.call(ctx, token, http.MethodPost, CloudGcpServiceResourceManager, path+":getIamPolicy", options,
		policy); err != nil {
		return err
	}
	ours := map[string]bool{
		stack.roleName(stack.ProjectRole):  true,
		stack.roleName(stack.ProviderRole): true,
	}
	kept := []cloudGcpBinding{}
	for _, binding := range policy.Bindings {
		if ours[binding.Role] {
			// the role is the stack's own, so its binding is too
			continue
		}
		kept = append(kept, binding)
	}
	if add {
		kept = append(kept, self.projectBindings(stack)...)
	}
	write := &cloudGcpPolicy{Version: 3, Etag: policy.Etag, Bindings: kept}
	return self.call(ctx, token, http.MethodPost, CloudGcpServiceResourceManager, path+":setIamPolicy",
		map[string]any{"policy": write}, nil)
}

// Lets the stack pool's principals impersonate its service account.
func (self *cloudGcpApi) bindAccount(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	body := map[string]any{"policy": cloudGcpPolicy{Bindings: []cloudGcpBinding{{
		Role:    cloudGcpWorkloadIdentityUserRole,
		Members: []string{cloudGcpPrincipalSetPrefix + stack.poolResource() + "/*"},
	}}}}
	path := cloudGcpIamPath(stack.Project, "/serviceAccounts/"+url.PathEscape(stack.ServiceAccountEmail())+":setIamPolicy")
	return self.call(ctx, token, http.MethodPost, CloudGcpServiceIam, path, body, nil)
}

// The path of the stack's pool.
func (self *cloudGcpStack) poolPath() string {
	return cloudGcpIamPath(self.Project, "/locations/global/workloadIdentityPools/"+url.PathEscape(self.Pool))
}

// Makes the stack's pool and waits for it.
func (self *cloudGcpApi) createPool(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	operation := &cloudGcpLongOperation{}
	body := map[string]any{
		"displayName": "URnetwork stack",
		"description": "The devices that manage URnetwork stack " + stack.label(),
	}
	path := cloudGcpIamPath(stack.Project, "/locations/global/workloadIdentityPools?workloadIdentityPoolId="+
		url.QueryEscape(stack.Pool))
	err := self.call(ctx, token, http.MethodPost, CloudGcpServiceIam, path, body, operation)
	if errors.Is(err, errCloudGcpExists) {
		return nil
	}
	if err != nil {
		return err
	}
	return self.waitLongOperation(ctx, token, CloudGcpServiceIam, "projects/", operation)
}

// Adds the X.509 provider of the device whose stack CA is caDer, its trust store that CA alone, and waits for it. The
// subject the token names is the leaf's common name (cloud_gcp_credential.go).
func (self *cloudGcpApi) addProvider(ctx context.Context, token []byte, stack *cloudGcpStack, caDer []byte,
	certificateSha256 string) error {
	providerId, err := cloudGcpProviderId(certificateSha256)
	if err != nil {
		return err
	}
	if len(caDer) == 0 {
		return fmt.Errorf("%w: no device CA", errCloudGcpSettings)
	}
	operation := &cloudGcpLongOperation{}
	body := map[string]any{
		"displayName":      "URnetwork device",
		"attributeMapping": map[string]string{"google.subject": "assertion.subject.dn.cn"},
		"x509": map[string]any{"trustStore": map[string]any{"trustAnchors": []map[string]string{{
			"pemCertificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer})),
		}}}},
	}
	path := stack.poolPath() + "/providers?workloadIdentityPoolProviderId=" + url.QueryEscape(providerId)
	err = self.call(ctx, token, http.MethodPost, CloudGcpServiceIam, path, body, operation)
	if errors.Is(err, errCloudGcpExists) {
		return nil
	}
	if err != nil {
		return err
	}
	return self.waitLongOperation(ctx, token, CloudGcpServiceIam, "projects/", operation)
}

// Removes the provider of the device whose stack CA's SHA-256 is certificateSha256, closing its access; one gone
// already counts as removed.
func (self *cloudGcpApi) removeProvider(ctx context.Context, token []byte, stack *cloudGcpStack, certificateSha256 string) error {
	providerId, err := cloudGcpProviderId(certificateSha256)
	if err != nil {
		return err
	}
	operation := &cloudGcpLongOperation{}
	path := stack.poolPath() + "/providers/" + url.PathEscape(providerId)
	err = self.call(ctx, token, http.MethodDelete, CloudGcpServiceIam, path, nil, operation)
	if errors.Is(err, errCloudGcpNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return self.waitLongOperation(ctx, token, CloudGcpServiceIam, "projects/", operation)
}

// The device identity a stack is made with: its stack CA certificate and that certificate's SHA-256 in hex.
type cloudGcpDeviceCa struct {
	CaDer             []byte
	CertificateSha256 string
}

// Binds the instance role on the stack's VM and on its disk.
func (self *cloudGcpApi) bindCompute(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	if err := self.bindResource(ctx, token, stack, "instances", stack.Instance); err != nil {
		return err
	}
	return self.bindResource(ctx, token, stack, "disks", stack.Disk)
}

// Makes the whole stack under the setup token (the file headers' order): the APIs, the project number, the account and
// roles, the pool with the device's provider, the account's and the project's bindings, then the network, disk and VM,
// and last the instance role on the VM and disk. Answers the stack with its project number set.
func (self *cloudGcpApi) createStack(ctx context.Context, token []byte, args *cloudGcpCreateArgs, device *cloudGcpDeviceCa) error {
	stack := args.Stack
	if device == nil {
		return fmt.Errorf("%w: no device identity", errCloudGcpSettings)
	}
	if !slices.Contains(self.settings.RegionZones[stack.Region], stack.Zone) {
		return fmt.Errorf("%w: the zone is not one the region offers", errCloudGcpNotOffered)
	}
	// everything the VM needs is checked before the first call, so a refusal leaves nothing made
	if _, err := self.instanceBody(args); err != nil {
		return err
	}
	if args.DataDiskGiB <= 0 {
		return fmt.Errorf("%w: no data disk size", errCloudGcpSettings)
	}
	if err := self.enableServices(ctx, token, stack.Project); err != nil {
		return err
	}
	number, err := self.projectNumber(ctx, token, stack.Project)
	if err != nil {
		return err
	}
	if stack.ProjectNumber != "" && stack.ProjectNumber != number {
		return fmt.Errorf("%w: the project's number changed", errCloudGcpResponse)
	}
	stack.ProjectNumber = number
	steps := []func() error{
		func() error { return self.createAccountAndRoles(ctx, token, stack) },
		func() error { return self.createPool(ctx, token, stack) },
		func() error { return self.addProvider(ctx, token, stack, device.CaDer, device.CertificateSha256) },
		func() error { return self.bindAccount(ctx, token, stack) },
		func() error { return self.bindProject(ctx, token, stack, true) },
		func() error { return self.createCompute(ctx, token, args) },
		func() error { return self.bindCompute(ctx, token, stack) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// Deletes what only the setup token may, so nothing of the stack is left once the kept credential has deleted the VM,
// the disk and the providers: the project's bindings, the pool, the account, the roles, the subnetwork and the network,
// each gone already counting as deleted.
func (self *cloudGcpApi) deleteSetup(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	if err := self.bindProject(ctx, token, stack, false); err != nil {
		return err
	}
	deleteOne := func(service string, path string) error {
		err := self.call(ctx, token, http.MethodDelete, service, path, nil, nil)
		if errors.Is(err, errCloudGcpNotFound) {
			return nil
		}
		return err
	}
	iamPaths := []string{
		stack.poolPath(),
		cloudGcpIamPath(stack.Project, "/serviceAccounts/"+url.PathEscape(stack.ServiceAccountEmail())),
		cloudGcpIamPath(stack.Project, "/roles/"+url.PathEscape(stack.InstanceRole)),
		cloudGcpIamPath(stack.Project, "/roles/"+url.PathEscape(stack.ProjectRole)),
		cloudGcpIamPath(stack.Project, "/roles/"+url.PathEscape(stack.ProviderRole)),
	}
	for _, path := range iamPaths {
		if err := deleteOne(CloudGcpServiceIam, path); err != nil {
			return err
		}
	}
	for _, path := range []string{
		"/regions/" + url.PathEscape(stack.Region) + "/subnetworks/" + url.PathEscape(stack.Subnetwork),
		"/global/networks/" + url.PathEscape(stack.Network),
	} {
		operation := &cloudGcpComputeOperation{}
		err := self.call(ctx, token, http.MethodDelete, CloudGcpServiceCompute, cloudGcpComputePath(stack.Project, path),
			nil, operation)
		if errors.Is(err, errCloudGcpNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := self.waitComputeOperation(ctx, token, stack.Project, operation); err != nil {
			return err
		}
	}
	return nil
}
