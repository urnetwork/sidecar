//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack's Compute Engine resources (DESIGN-COMPUTE.md §11.3, D-ENC-22; STORAGE-814 T66):
//
//	network    a VPC network of the stack's own in custom mode, one subnetwork in the VM's region, and no firewall
//	           rule at all, so only the network's implied deny-ingress holds and nothing reaches the VM from outside
//	disk       the data disk, apart from the VM and attached with autoDelete off, so it outlives the VM (EPC-10); its
//	           type per family a setting (vendor detail 5)
//	VM         an enclave a confidential VM: TDX on c3 and c4, SEV-SNP on n2d with AMD Milan, host maintenance
//	           TERMINATE since neither live-migrates; Shielded VM's vTPM on; gVNIC; the boot disk and the data disk on
//	           NVMe; the release's public image; an ephemeral external IPv4 address, egress only; no service account,
//	           so the VM holds no cloud credential (FI-35); its metadata the invite (and an enclave's bootstrap and
//	           nonce) alone; the label ur-stack
//
// A rerun makes nothing twice: each insert that answers 409 is taken as made, and the stack is found by the label and
// the name its id derives. Kept-credential acts (start, stop, resize, delete, the serial console, a replaced invite)
// are this file's too; each takes its token from the caller. Safe for concurrent use: nothing here keeps state.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The VM states Compute Engine reports, as the engine names them.
const (
	cloudGcpVmRunning  = "running"
	cloudGcpVmStopped  = "stopped"
	cloudGcpVmStarting = "starting"
	cloudGcpVmStopping = "stopping"
	cloudGcpVmGone     = "gone"
)

// The data disk's device name inside the VM, which the image mounts.
const cloudGcpDataDeviceName = "ur-data"

// What a create makes: the stack's names, its plan and what its VM boots with.
type cloudGcpCreateArgs struct {
	Stack       *cloudGcpStack
	Kind        string
	MachineType string
	DataDiskGiB int64
	// The VM's metadata: the single-use invite, a secret the VM alone reads; an enclave's bootstrap B and evidence
	// nonce where the kind has them. Nothing else of the person's.
	Invite    string
	Bootstrap string
	Nonce     string
	// The VM boots without the stack's data disk, which another of its VMs still has (cloud_enclave_update.go).
	NoDataDisk bool

	// Google's id of the data disk createCompute's own insert made; "" where the disk was there before.
	madeDiskId string
}

// The path of a project's compute resource.
func cloudGcpComputePath(project string, rest string) string {
	return "/compute/v1/projects/" + url.PathEscape(project) + rest
}

// The confidential type, least CPU platform, data disk type and boot disk type a VM of kind on machineType takes,
// refusing a family the settings do not offer for it.
func (self *cloudGcpApi) vmShape(kind string, machineType string) (string, string, string, string, error) {
	family := cloudGcpMachineFamily(machineType)
	dataDiskType, dataOk := self.settings.DataDiskTypes[family]
	bootDiskType, bootOk := self.settings.BootDiskTypes[family]
	if !dataOk || !bootOk {
		return "", "", "", "", fmt.Errorf("%w: no disk type for the %s family", errCloudGcpNotOffered, family)
	}
	if !cloudGcpKindIsEnclave(kind) {
		return "", "", dataDiskType, bootDiskType, nil
	}
	confidentialType, ok := self.settings.FamilyConfidentialTypes[family]
	if !ok {
		return "", "", "", "", fmt.Errorf("%w: the %s family runs no enclave", errCloudGcpNotOffered, family)
	}
	return confidentialType, self.settings.FamilyMinCpuPlatforms[family], dataDiskType, bootDiskType, nil
}

// Whether kind runs in a confidential VM: the indexer enclave and an agents' enclave, not the plain indexer.
func cloudGcpKindIsEnclave(kind string) bool {
	return kind == "indexer_enclave" || kind == "agents_enclave"
}

// The stack's network: custom mode, regional routing, and no firewall rule.
func (self *cloudGcpApi) networkBody(stack *cloudGcpStack) map[string]any {
	return map[string]any{
		"name":                  stack.Network,
		"description":           "URnetwork stack " + stack.label() + ": egress only, no firewall rule",
		"autoCreateSubnetworks": false,
		"routingConfig":         map[string]any{"routingMode": "REGIONAL"},
	}
}

// The stack's one subnetwork, in its region.
func (self *cloudGcpApi) subnetworkBody(stack *cloudGcpStack) map[string]any {
	return map[string]any{
		"name":        stack.Subnetwork,
		"network":     "projects/" + stack.Project + "/global/networks/" + stack.Network,
		"ipCidrRange": self.settings.SubnetworkIpRange,
		"stackType":   "IPV4_ONLY",
	}
}

// The data disk: dataDiskGiB of the family's type, labelled with the stack.
func (self *cloudGcpApi) diskBody(stack *cloudGcpStack, diskType string, dataDiskGiB int64) map[string]any {
	return map[string]any{
		"name":   stack.Disk,
		"sizeGb": strconv.FormatInt(dataDiskGiB, 10),
		"type":   "projects/" + stack.Project + "/zones/" + stack.Zone + "/diskTypes/" + diskType,
		"labels": map[string]string{cloudGcpStackLabel: stack.label()},
	}
}

// The VM (the file's header): its body as instances.insert takes it.
func (self *cloudGcpApi) instanceBody(args *cloudGcpCreateArgs) (map[string]any, error) {
	stack := args.Stack
	image, err := self.settings.kindImage(args.Kind)
	if err != nil {
		return nil, err
	}
	if args.Invite == "" {
		return nil, fmt.Errorf("%w: no invite", errCloudGcpSettings)
	}
	confidentialType, minCpuPlatform, _, bootDiskType, err := self.vmShape(args.Kind, args.MachineType)
	if err != nil {
		return nil, err
	}
	items := []map[string]string{{"key": cloudGcpMetadataInvite, "value": args.Invite}}
	if args.Bootstrap != "" {
		items = append(items, map[string]string{"key": cloudGcpMetadataBootstrap, "value": args.Bootstrap})
	}
	if args.Nonce != "" {
		items = append(items, map[string]string{"key": cloudGcpMetadataNonce, "value": args.Nonce})
	}
	disks := []map[string]any{{
		"boot":       true,
		"autoDelete": true,
		"type":       "PERSISTENT",
		"interface":  "NVME",
		"initializeParams": map[string]any{
			"sourceImage": cloudGcpImageOf(image, args.Bootstrap),
			"diskType":    "zones/" + stack.Zone + "/diskTypes/" + bootDiskType,
			"diskSizeGb":  strconv.FormatInt(self.settings.BootDiskGiB, 10),
		},
	}}
	if !args.NoDataDisk {
		disks = append(disks, self.dataDiskBody(stack))
	}
	body := map[string]any{
		"name":        stack.Instance,
		"description": "URnetwork stack " + stack.label(),
		"machineType": "zones/" + stack.Zone + "/machineTypes/" + args.MachineType,
		"labels":      map[string]string{cloudGcpStackLabel: stack.label()},
		"metadata":    map[string]any{"items": items},
		"disks":       disks,
		"networkInterfaces": []map[string]any{{
			"network":    "projects/" + stack.Project + "/global/networks/" + stack.Network,
			"subnetwork": "projects/" + stack.Project + "/regions/" + stack.Region + "/subnetworks/" + stack.Subnetwork,
			"nicType":    "GVNIC",
			"stackType":  "IPV4_ONLY",
			// an ephemeral external address: egress only, since no firewall rule lets anything in (D-ENC-22)
			"accessConfigs": []map[string]any{{"type": "ONE_TO_ONE_NAT", "name": "External NAT"}},
		}},
		"shieldedInstanceConfig": map[string]any{
			"enableSecureBoot":          self.settings.SecureBoot && args.Kind != CloudKindIndexer,
			"enableVtpm":                true,
			"enableIntegrityMonitoring": true,
		},
		// no service account: the VM holds no credential of the person's cloud (FI-35)
		"serviceAccounts": []any{},
	}
	if confidentialType != "" {
		body["disks"] = append(body["disks"].([]map[string]any), cloudGcpScratchDisk(stack, bootDiskType))
		body["confidentialInstanceConfig"] = map[string]any{"confidentialInstanceType": confidentialType}
		// neither TDX nor SEV-SNP live-migrates, so maintenance stops the VM and the cloud restarts it (§11.3)
		body["scheduling"] = map[string]any{"onHostMaintenance": "TERMINATE", "automaticRestart": true}
		if minCpuPlatform != "" {
			body["minCpuPlatform"] = minCpuPlatform
		}
	}
	return body, nil
}

// The stack's data disk as a VM attaches it: read and written, and kept when the VM goes.
func (self *cloudGcpApi) dataDiskBody(stack *cloudGcpStack) map[string]any {
	return map[string]any{
		"boot":       false,
		"autoDelete": false,
		"type":       "PERSISTENT",
		"interface":  "NVME",
		"deviceName": cloudGcpDataDeviceName,
		"source":     "projects/" + stack.Project + "/zones/" + stack.Zone + "/disks/" + stack.Disk,
	}
}

// Inserts at path, taking a 409 as made, and waits for the insert's operation: the id of what this very insert made, ""
// where it was there before or Google didn't name it.
func (self *cloudGcpApi) insertCompute(ctx context.Context, token []byte, project string, path string, body any) (string, error) {
	operation := &cloudGcpComputeOperation{}
	err := self.call(ctx, token, http.MethodPost, CloudGcpServiceCompute, cloudGcpComputePath(project, path), body,
		operation)
	if errors.Is(err, errCloudGcpExists) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := self.waitComputeOperation(ctx, token, project, operation); err != nil {
		return "", err
	}
	if operation.Type != "insert" || operation.TargetId == "0" {
		return "", nil
	}
	return operation.TargetId, nil
}

// Makes the stack's network, subnetwork, data disk and VM under the setup token, each found where a run made it. The
// IAM a kept credential needs is cloud_gcp_iam.go's, made before the VM, so the VM never waits on it.
func (self *cloudGcpApi) createCompute(ctx context.Context, token []byte, args *cloudGcpCreateArgs) error {
	stack := args.Stack
	_, _, dataDiskType, _, err := self.vmShape(args.Kind, args.MachineType)
	if err != nil {
		return err
	}
	instance, err := self.instanceBody(args)
	if err != nil {
		return err
	}
	if args.DataDiskGiB <= 0 {
		return fmt.Errorf("%w: no data disk size", errCloudGcpSettings)
	}
	steps := []struct {
		path       string
		body       any
		isDataDisk bool
	}{
		{path: "/global/networks", body: self.networkBody(stack)},
		{path: "/regions/" + url.PathEscape(stack.Region) + "/subnetworks", body: self.subnetworkBody(stack)},
		{path: "/zones/" + url.PathEscape(stack.Zone) + "/disks", body: self.diskBody(stack, dataDiskType, args.DataDiskGiB), isDataDisk: true},
		{path: "/zones/" + url.PathEscape(stack.Zone) + "/instances", body: instance},
	}
	for _, step := range steps {
		madeId, err := self.insertCompute(ctx, token, stack.Project, step.path, step.body)
		if err != nil {
			return err
		}
		if step.isDataDisk {
			args.madeDiskId = madeId
		}
	}
	return nil
}

// Makes one more VM of the stack under the setup token, found where a run made it, and binds the stack's role on it.
func (self *cloudGcpApi) createNext(ctx context.Context, token []byte, args *cloudGcpCreateArgs) error {
	stack := args.Stack
	instance, err := self.instanceBody(args)
	if err != nil {
		return err
	}
	if err := self.checkDataDisk(ctx, token, stack); err != nil {
		return err
	}
	if _, err := self.insertCompute(ctx, token, stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/instances", instance); err != nil {
		return err
	}
	return self.bindResource(ctx, token, stack, "instances", stack.Instance)
}

// Fails where a VM that is not the stack's has the stack's data disk, so a move the cloud would refuse at its last step
// makes and stops nothing.
func (self *cloudGcpApi) checkDataDisk(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	path := cloudGcpComputePath(stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/disks/"+url.PathEscape(stack.Disk))
	read := struct {
		// the instances, by url
		Users []string `json:"users"`
	}{}
	if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, &read); err != nil {
		return err
	}
	for _, user := range read.Users {
		if _, ok := cloudGcpInstanceIncarnation(stack.StackId, cloudGcpLastSegment(user)); !ok {
			return errCloudGcpDiskElsewhere
		}
	}
	return nil
}

// Moves the stack's data disk from from's VM, stopped first so its last writes are down, to next's, under the setup
// token. Google attaches a disk for writing to one VM at a time, so it is detached before it is attached, and a run
// that stopped between the two goes on from there. A VM already gone holds nothing.
func (self *cloudGcpApi) moveDataDisk(ctx context.Context, token []byte, from *cloudGcpStack, next *cloudGcpStack) error {
	if err := self.checkDataDisk(ctx, token, next); err != nil {
		return err
	}
	source, err := self.instance(ctx, token, from)
	if err != nil {
		return err
	}
	if source != nil && source.Status != "TERMINATED" {
		if err := self.stop(ctx, token, from); err != nil {
			return err
		}
	}
	if source.hasDisk(from) {
		if err := self.instanceAct(ctx, token, from, "detachDisk?deviceName="+url.QueryEscape(cloudGcpDataDeviceName), nil); err != nil {
			return err
		}
	}
	target, err := self.instance(ctx, token, next)
	if err != nil {
		return err
	}
	if target == nil {
		return errCloudGcpNotFound
	}
	if target.hasDisk(next) {
		return nil
	}
	return self.instanceAct(ctx, token, next, "attachDisk", self.dataDiskBody(next))
}

// A VM as instances.get and the aggregated list answer it: what is read of it.
type cloudGcpInstance struct {
	Name   string `json:"name"`
	Zone   string `json:"zone"`
	Status string `json:"status"`
	// Google's explanation of the status, empty where it has none.
	StatusMessage string            `json:"statusMessage"`
	Created       time.Time         `json:"creationTimestamp"`
	MachineType   string            `json:"machineType"`
	Labels        map[string]string `json:"labels"`
	Metadata      struct {
		Fingerprint string `json:"fingerprint"`
		Items       []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"items"`
	} `json:"metadata"`
	Disks []struct {
		DeviceName string `json:"deviceName"`
		Source     string `json:"source"`
	} `json:"disks"`
}

// Whether the VM has stack's data disk; a VM that is gone has none.
func (self *cloudGcpInstance) hasDisk(stack *cloudGcpStack) bool {
	if self == nil {
		return false
	}
	for _, disk := range self.Disks {
		if disk.DeviceName == cloudGcpDataDeviceName && cloudGcpLastSegment(disk.Source) == stack.Disk {
			return true
		}
	}
	return false
}

// The VM labelled with stackId whose name is one stackId derives, and the zone it is in; nil without error where the
// project holds none. While an image update has two, it is the later incarnation's. Two of one name are refused, as no
// run makes two.
func (self *cloudGcpApi) findInstance(ctx context.Context, token []byte, project string, stackId Id) (*cloudGcpInstance, error) {
	stack := newCloudGcpStack(stackId, project, "", "", "")
	return self.oneInstance(ctx, token, project, stackId, "labels."+cloudGcpStackLabel+"="+stack.label(), func(instance *cloudGcpInstance) bool {
		return instance.Labels[cloudGcpStackLabel] == stack.label()
	})
}

// The VM of the name stackId derives, whatever it is labelled; nil without error where the project holds none.
func (self *cloudGcpApi) namedInstance(ctx context.Context, token []byte, project string, stackId Id) (*cloudGcpInstance, error) {
	stack := newCloudGcpStack(stackId, project, "", "", "")
	return self.oneInstance(ctx, token, project, stackId, "name="+stack.Instance, func(instance *cloudGcpInstance) bool {
		return instance.Name == stack.Instance
	})
}

// The VM in any zone of the project that filter lists, is takes and stackId names, nil for none: of an image update's two,
// the later incarnation's.
func (self *cloudGcpApi) oneInstance(ctx context.Context, token []byte, project string, stackId Id, filter string, is func(instance *cloudGcpInstance) bool) (*cloudGcpInstance, error) {
	query := url.Values{}
	query.Set("filter", filter)
	query.Set("returnPartialSuccess", "true")
	var found *cloudGcpInstance
	foundIncarnation := uint64(0)
	pageToken := ""
	for range self.settings.ListPageMaxCount {
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}
		page := &struct {
			Items map[string]struct {
				Instances []*cloudGcpInstance `json:"instances"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}{}
		path := cloudGcpComputePath(project, "/aggregated/instances?"+query.Encode())
		if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, page); err != nil {
			return nil, err
		}
		for _, scope := range page.Items {
			for _, instance := range scope.Instances {
				if instance == nil || !is(instance) {
					continue
				}
				incarnation, ok := cloudGcpInstanceIncarnation(stackId, instance.Name)
				if !ok {
					continue
				}
				if found != nil && found.Name == instance.Name {
					return nil, fmt.Errorf("%w: two VMs carry the stack's label and name", errCloudGcpResponse)
				}
				if found == nil || foundIncarnation < incarnation {
					found, foundIncarnation = instance, incarnation
				}
			}
		}
		if page.NextPageToken == "" {
			return found, nil
		}
		pageToken = page.NextPageToken
	}
	return nil, fmt.Errorf("%w: past %d pages", errCloudGcpResponse, self.settings.ListPageMaxCount)
}

// The stack's VM, nil without error where it is gone. The kept credential's role is bound on the VM itself, and that
// binding goes with the VM, so Google refuses a read of a deleted VM rather than answering 404: where the data disk,
// bound apart, still reads with the same token, a refused VM is taken as gone (an enclave's VM deleted alone,
// D-ENC-19), and otherwise the refusal stands.
func (self *cloudGcpApi) instance(ctx context.Context, token []byte, stack *cloudGcpStack) (*cloudGcpInstance, error) {
	instance := &cloudGcpInstance{}
	path := cloudGcpComputePath(stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/instances/"+url.PathEscape(stack.Instance))
	err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, instance)
	if errors.Is(err, errCloudGcpNotFound) {
		return nil, nil
	}
	if errors.Is(err, errCloudGcpDenied) {
		if _, diskErr := self.diskGiB(ctx, token, stack); diskErr == nil {
			return nil, nil
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if instance.Name != stack.Instance || instance.Labels[cloudGcpStackLabel] != stack.label() {
		return nil, fmt.Errorf("%w: the VM is not the stack's", errCloudGcpResponse)
	}
	return instance, nil
}

// A data disk as disks.get answers it: what is read of it.
type cloudGcpDisk struct {
	Id     string            `json:"id"`
	Name   string            `json:"name"`
	SizeGb string            `json:"sizeGb"`
	Labels map[string]string `json:"labels"`
	// The machines it is attached to, by their urls.
	Users          []string `json:"users"`
	LastAttachedAt string   `json:"lastAttachTimestamp"`
	LastDetachedAt string   `json:"lastDetachTimestamp"`
	// Whether Google names anything it was made or is copied from.
	hasSource bool
}

// Reads the disk, and as its source every field Google names one in, also one it adds later: an image's, a snapshot's,
// another disk's, or the primary disk that this one follows.
func (self *cloudGcpDisk) UnmarshalJSON(data []byte) error {
	type plain cloudGcpDisk
	read := plain{}
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for field, value := range fields {
		if strings.HasPrefix(field, "source") || strings.HasPrefix(field, "async") {
			read.hasSource = read.hasSource || !slices.Contains([]string{"null", `""`, "{}", "[]"}, string(value))
		}
	}
	*self = cloudGcpDisk(read)
	return nil
}

// The disk as the wizard judges it for stack.
func (self *cloudGcpDisk) facts(stack *cloudGcpStack) *CloudDataDisk {
	facts := &CloudDataDisk{
		Id: self.Id, IsLabelled: self.Labels[cloudGcpStackLabel] == stack.label(), IsMadeEmpty: !self.hasSource,
		WasDetached: self.LastDetachedAt != "",
	}
	for _, user := range self.Users {
		if strings.HasSuffix(user, "/projects/"+stack.Project+"/zones/"+stack.Zone+"/instances/"+stack.Instance) {
			facts.IsOnVm = true
		} else {
			facts.IsOnOther = true
		}
	}
	// a time that does not read stays zero, which proves nothing
	if attachedAt, err := time.Parse(time.RFC3339, self.LastAttachedAt); err == nil {
		facts.AttachedAt = attachedAt
	}
	return facts
}

// The stack's data disk, nil without error where it is gone.
func (self *cloudGcpApi) disk(ctx context.Context, token []byte, stack *cloudGcpStack) (*cloudGcpDisk, error) {
	disk := &cloudGcpDisk{}
	path := cloudGcpComputePath(stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/disks/"+url.PathEscape(stack.Disk))
	err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, disk)
	if errors.Is(err, errCloudGcpNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if disk.Name != stack.Disk {
		return nil, fmt.Errorf("%w: the disk does not read", errCloudGcpResponse)
	}
	return disk, nil
}

// The data disk's size in GiB, 0 without error where it is gone.
func (self *cloudGcpApi) diskGiB(ctx context.Context, token []byte, stack *cloudGcpStack) (int64, error) {
	disk, err := self.disk(ctx, token, stack)
	if err != nil || disk == nil {
		return 0, err
	}
	size, err := strconv.ParseInt(disk.SizeGb, 10, 64)
	if err != nil || size <= 0 {
		return 0, fmt.Errorf("%w: the disk does not read", errCloudGcpResponse)
	}
	return size, nil
}

// The VM's state as the engine names it, its machine type, its data disk's size and, for a VM that is stopped or
// stopping, Google's words for why.
func (self *cloudGcpApi) status(ctx context.Context, token []byte, stack *cloudGcpStack) (*CloudVmStatus, error) {
	instance, err := self.instance(ctx, token, stack)
	if err != nil {
		return nil, err
	}
	if instance == nil {
		return &CloudVmStatus{State: cloudGcpVmGone}, nil
	}
	diskGiB, err := self.diskGiB(ctx, token, stack)
	if err != nil {
		return nil, err
	}
	state, err := cloudGcpVmState(instance.Status)
	if err != nil {
		return nil, err
	}
	reason := ""
	if state == cloudGcpVmStopped || state == cloudGcpVmStopping {
		reason = cloudWords(instance.StatusMessage, self.settings.ReasonMaxByteCount)
	}
	return &CloudVmStatus{State: state, MachineType: cloudGcpLastSegment(instance.MachineType), DataDiskGiB: diskGiB, Reason: reason}, nil
}

// The adapter's word for Google's.
func cloudGcpVmState(status string) (string, error) {
	switch status {
	case "RUNNING":
		return cloudGcpVmRunning, nil
	case "TERMINATED", "SUSPENDED":
		return cloudGcpVmStopped, nil
	case "STOPPING", "SUSPENDING":
		return cloudGcpVmStopping, nil
	case "PROVISIONING", "STAGING", "REPAIRING":
		return cloudGcpVmStarting, nil
	}
	return "", fmt.Errorf("%w: a VM state that does not read", errCloudGcpResponse)
}

// Posts an act to the stack's VM (start, stop, setMachineType, setMetadata) and waits for its operation.
func (self *cloudGcpApi) instanceAct(ctx context.Context, token []byte, stack *cloudGcpStack, act string, body any) error {
	operation := &cloudGcpComputeOperation{}
	path := cloudGcpComputePath(stack.Project,
		"/zones/"+url.PathEscape(stack.Zone)+"/instances/"+url.PathEscape(stack.Instance)+"/"+act)
	if err := self.call(ctx, token, http.MethodPost, CloudGcpServiceCompute, path, body, operation); err != nil {
		return err
	}
	return self.waitComputeOperation(ctx, token, stack.Project, operation)
}

// Starts the stopped VM.
func (self *cloudGcpApi) start(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	return self.instanceAct(ctx, token, stack, "start", nil)
}

// Stops the running VM.
func (self *cloudGcpApi) stop(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	return self.instanceAct(ctx, token, stack, "stop", nil)
}

// Moves the stopped VM to machineType, which must keep the family, so the confidential type and the disks' types stay
// what the VM was made with, and grows the data disk to dataDiskGiB (0: unchanged), refusing a shrink.
func (self *cloudGcpApi) resize(ctx context.Context, token []byte, stack *cloudGcpStack, machineType string,
	dataDiskGiB int64) error {
	instance, err := self.instance(ctx, token, stack)
	if err != nil {
		return err
	}
	if instance == nil {
		return errCloudGcpNotFound
	}
	current := cloudGcpLastSegment(instance.MachineType)
	if machineType != "" && machineType != current {
		if cloudGcpMachineFamily(machineType) != cloudGcpMachineFamily(current) {
			return fmt.Errorf("%w: a resize keeps the machine family", errCloudGcpNotOffered)
		}
		body := map[string]any{"machineType": "zones/" + stack.Zone + "/machineTypes/" + machineType}
		if err := self.instanceAct(ctx, token, stack, "setMachineType", body); err != nil {
			return err
		}
	}
	if dataDiskGiB == 0 {
		return nil
	}
	size, err := self.diskGiB(ctx, token, stack)
	if err != nil {
		return err
	}
	switch {
	case size == 0:
		return errCloudGcpNotFound
	case dataDiskGiB < size:
		return fmt.Errorf("%w: a disk never shrinks", errCloudGcpNotOffered)
	case dataDiskGiB == size:
		return nil
	}
	operation := &cloudGcpComputeOperation{}
	path := cloudGcpComputePath(stack.Project,
		"/zones/"+url.PathEscape(stack.Zone)+"/disks/"+url.PathEscape(stack.Disk)+"/resize")
	body := map[string]any{"sizeGb": strconv.FormatInt(dataDiskGiB, 10)}
	if err := self.call(ctx, token, http.MethodPost, CloudGcpServiceCompute, path, body, operation); err != nil {
		return err
	}
	return self.waitComputeOperation(ctx, token, stack.Project, operation)
}

// Replaces the VM's invite in its metadata while it waits (question storage-plan-cloud-restarts, QD-1542: setMetadata
// on the stack's VM is in the kept role), keeping every other item and naming the fingerprint read, so a write
// between the read and this one is refused rather than lost.
func (self *cloudGcpApi) replaceInvite(ctx context.Context, token []byte, stack *cloudGcpStack, invite string) error {
	if invite == "" {
		return fmt.Errorf("%w: no invite", errCloudGcpSettings)
	}
	return self.replaceMetadata(ctx, token, stack, map[string]string{cloudGcpMetadataInvite: invite})
}

// Gives the VM new boot values and starts it on them: stopped where it is not, B, the nonce and the invite replaced
// together, so no boot reads one incarnation's beside another's, and started. Each part may run again.
func (self *cloudGcpApi) restart(ctx context.Context, token []byte, stack *cloudGcpStack, bootstrap string, nonce string, invite string) error {
	if bootstrap == "" || nonce == "" || invite == "" {
		return fmt.Errorf("%w: a restart needs B, a nonce and an invite", errCloudGcpSettings)
	}
	instance, err := self.instance(ctx, token, stack)
	if err != nil {
		return err
	}
	if instance == nil {
		return errCloudGcpNotFound
	}
	if instance.Status != "TERMINATED" {
		if err := self.stop(ctx, token, stack); err != nil {
			return err
		}
	}
	if err := self.replaceMetadata(ctx, token, stack, map[string]string{
		cloudGcpMetadataBootstrap: bootstrap, cloudGcpMetadataNonce: nonce, cloudGcpMetadataInvite: invite,
	}); err != nil {
		return err
	}
	return self.start(ctx, token, stack)
}

// Writes values over the VM's metadata, every other item kept, on the fingerprint read.
func (self *cloudGcpApi) replaceMetadata(ctx context.Context, token []byte, stack *cloudGcpStack, values map[string]string) error {
	instance, err := self.instance(ctx, token, stack)
	if err != nil {
		return err
	}
	if instance == nil {
		return errCloudGcpNotFound
	}
	items := []map[string]string{}
	for _, item := range instance.Metadata.Items {
		if _, replaced := values[item.Key]; !replaced {
			items = append(items, map[string]string{"key": item.Key, "value": item.Value})
		}
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		items = append(items, map[string]string{"key": key, "value": values[key]})
	}
	body := map[string]any{"fingerprint": instance.Metadata.Fingerprint, "items": items}
	return self.instanceAct(ctx, token, stack, "setMetadata", body)
}

// Deletes the stack's VM, then its data disk, each gone already counting as deleted.
func (self *cloudGcpApi) deleteCompute(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	return self.deleteZonal(ctx, token, stack,
		"/zones/"+url.PathEscape(stack.Zone)+"/instances/"+url.PathEscape(stack.Instance),
		"/zones/"+url.PathEscape(stack.Zone)+"/disks/"+url.PathEscape(stack.Disk))
}

// Deletes the stack's data disk alone, gone already counting as deleted. Google refuses one that a machine uses.
func (self *cloudGcpApi) deleteDisk(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	return self.deleteZonal(ctx, token, stack, "/zones/"+url.PathEscape(stack.Zone)+"/disks/"+url.PathEscape(stack.Disk))
}

// Deletes the stack's VM alone, gone already counting as deleted: its data disk, attached with autoDelete off, stays
// for the next incarnation (D-ENC-19), as do the stack's identities. It is read first, since the kept credential's
// right on the VM goes with it, and Google refuses its second delete (instance).
func (self *cloudGcpApi) deleteInstance(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	if instance, err := self.instance(ctx, token, stack); err != nil || instance == nil {
		return err
	}
	return self.deleteZonal(ctx, token, stack, "/zones/"+url.PathEscape(stack.Zone)+"/instances/"+url.PathEscape(stack.Instance))
}

// Deletes each of the stack project's compute resources at paths in turn, waiting for each, one gone already counting
// as deleted.
func (self *cloudGcpApi) deleteZonal(ctx context.Context, token []byte, stack *cloudGcpStack, paths ...string) error {
	for _, path := range paths {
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

// The VM's serial port 1 output from its start, read page by page by each answer's next offset
// (instances.getSerialPortOutput's start): at most maxByteCount bytes, refused whole past that, and past
// SerialPageMaxCount pages. Compute Engine keeps the latest 1 MB; where it dropped older output, an answer starts past
// the offset asked, and what it kept is read from there.
func (self *cloudGcpApi) readSerial(ctx context.Context, token []byte, stack *cloudGcpStack, maxByteCount int64) ([]byte, error) {
	if maxByteCount <= 0 {
		return nil, fmt.Errorf("%w: no console bound", errCloudGcpSettings)
	}
	output := []byte{}
	offset := int64(0)
	for range self.settings.SerialPageMaxCount {
		page := &struct {
			Contents string `json:"contents"`
			Start    string `json:"start"`
			Next     string `json:"next"`
		}{}
		path := cloudGcpComputePath(stack.Project, "/zones/"+url.PathEscape(stack.Zone)+"/instances/"+
			url.PathEscape(stack.Instance)+"/serialPort?port=1&start="+strconv.FormatInt(offset, 10))
		if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, page); err != nil {
			return nil, err
		}
		start, startErr := strconv.ParseInt(page.Start, 10, 64)
		next, nextErr := strconv.ParseInt(page.Next, 10, 64)
		// next counts bytes the port wrote, which may differ from the text's length where it held no UTF-8
		if startErr != nil || nextErr != nil || start < offset || next < start {
			return nil, fmt.Errorf("%w: a console page that does not read", errCloudGcpResponse)
		}
		if maxByteCount < int64(len(output))+int64(len(page.Contents)) {
			return nil, fmt.Errorf("%w: console output past %d bytes", errCloudGcpResponse, maxByteCount)
		}
		output = append(output, page.Contents...)
		if next == offset || len(page.Contents) == 0 {
			return output, nil
		}
		offset = next
	}
	return nil, fmt.Errorf("%w: console output past %d pages", errCloudGcpResponse, self.settings.SerialPageMaxCount)
}
