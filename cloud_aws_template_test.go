//go:build !ios_extension && !sidecar_http && !sidecar_page

// Source checks for T67's direct CloudFormation stack. The fixed parts come from
// DESIGN-COMPUTE §11.3 and §11.7, STORAGE-814 T67, and DESIGN §5.8, D-SOCK-20 and §18.5.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type cloudAwsTemplateTestDocument struct {
	Transform  json.RawMessage
	Parameters map[string]map[string]any
	Conditions map[string]any
	Resources  map[string]cloudAwsTemplateTestResource
}

type cloudAwsTemplateTestResource struct {
	Type       string
	Condition  json.RawMessage
	DependsOn  json.RawMessage
	Properties map[string]any
}

// The same checks apply when the release template is added to this package.
func TestCloudAwsTemplateStructuralContract(t *testing.T) {
	encoded, err := os.ReadFile("cloud_aws_stack.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("the release template is pending. Synthetic fixtures cover the source checks.")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCloudAwsTemplateTestDocument(encoded); err != nil {
		t.Fatal(err)
	}
}

// Rejects repeated keys before looking at the direct resources and the selected Kind.
func checkCloudAwsTemplateTestDocument(encoded []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	if err := checkCloudAwsTemplateTestJson(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("expected one CloudFormation document")
	}
	template := &cloudAwsTemplateTestDocument{}
	if err := json.Unmarshal(encoded, template); err != nil {
		return err
	}
	if len(template.Transform) != 0 {
		return errors.New("a transform obscures the stack's direct resources")
	}
	for _, name := range []string{"Bootstrap", "Nonce", "Invite", "DeviceCa", "InstanceType", "DataDiskGiB", "Kind"} {
		if template.Parameters[name] == nil {
			return fmt.Errorf("the template omits parameter %s", name)
		}
	}
	allowedKinds, _ := template.Parameters["Kind"]["AllowedValues"].([]any)
	if len(allowedKinds) != 3 || !slices.Contains(allowedKinds, "indexer") ||
		!slices.Contains(allowedKinds, "indexer_enclave") || !slices.Contains(allowedKinds, "agents_enclave") {
		return errors.New("the Kind parameter must distinguish the three cloud setup kinds")
	}

	resourcesByType := map[string]string{}
	for name, resource := range template.Resources {
		switch {
		case resource.Type == "AWS::EC2::SecurityGroupIngress":
			return errors.New("the stack declares an ingress rule")
		case resource.Type == "AWS::EC2::NatGateway":
			return errors.New("the stack declares a NAT gateway")
		case resource.Type == "AWS::EC2::NetworkInterface" || resource.Type == "AWS::EC2::NetworkInterfaceAttachment":
			return errors.New("the stack must bind network interfaces directly in its instance")
		case resource.Type == "AWS::CloudFormation::Stack" || resource.Type == "AWS::CloudFormation::CustomResource" ||
			strings.HasPrefix(resource.Type, "Custom::"):
			return errors.New("an indirect resource obscures the stack's direct resources")
		}
		switch resource.Type {
		case "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::InternetGateway", "AWS::EC2::VPCGatewayAttachment",
			"AWS::EC2::RouteTable", "AWS::EC2::Route", "AWS::EC2::SubnetRouteTableAssociation",
			"AWS::EC2::SecurityGroup", "AWS::EC2::Instance", "AWS::EC2::LaunchTemplate", "AWS::EC2::Volume",
			"AWS::EC2::VolumeAttachment":
			if resourcesByType[resource.Type] != "" {
				return fmt.Errorf("the stack declares more than one %s", resource.Type)
			}
			resourcesByType[resource.Type] = name
		}
	}
	for _, kind := range []string{"VPC", "Subnet", "InternetGateway", "VPCGatewayAttachment", "RouteTable", "Route",
		"SubnetRouteTableAssociation", "SecurityGroup", "Instance", "LaunchTemplate", "Volume"} {
		if resourcesByType["AWS::EC2::"+kind] == "" {
			return fmt.Errorf("the stack omits its %s", kind)
		}
	}
	name := func(kind string) string { return resourcesByType["AWS::EC2::"+kind] }
	properties := func(kind string) map[string]any { return template.Resources[name(kind)].Properties }
	for _, binding := range []struct {
		source string
		field  string
		target string
	}{
		{source: "Subnet", field: "VpcId", target: "VPC"},
		{source: "VPCGatewayAttachment", field: "VpcId", target: "VPC"},
		{source: "VPCGatewayAttachment", field: "InternetGatewayId", target: "InternetGateway"},
		{source: "RouteTable", field: "VpcId", target: "VPC"},
		{source: "Route", field: "RouteTableId", target: "RouteTable"},
		{source: "Route", field: "GatewayId", target: "InternetGateway"},
		{source: "SubnetRouteTableAssociation", field: "RouteTableId", target: "RouteTable"},
		{source: "SubnetRouteTableAssociation", field: "SubnetId", target: "Subnet"},
		{source: "SecurityGroup", field: "VpcId", target: "VPC"},
	} {
		if !cloudAwsTemplateTestRef(properties(binding.source)[binding.field], name(binding.target)) {
			return fmt.Errorf("%s.%s must refer to the stack's %s", binding.source, binding.field, binding.target)
		}
	}
	if properties("Route")["DestinationCidrBlock"] != "0.0.0.0/0" {
		return errors.New("the public subnet has no IPv4 egress route through its internet gateway")
	}
	if ingress, present := properties("SecurityGroup")["SecurityGroupIngress"]; present {
		if rules, valid := ingress.([]any); !valid || len(rules) != 0 {
			return errors.New("the stack's security group declares ingress")
		}
	}
	if !cloudAwsTemplateTestRef(properties("Volume")["Size"], "DataDiskGiB") {
		return errors.New("the separately attached data volume must use DataDiskGiB")
	}

	instance := properties("Instance")
	if attachment := name("VolumeAttachment"); attachment != "" {
		if !cloudAwsTemplateTestRef(properties("VolumeAttachment")["InstanceId"], name("Instance")) ||
			!cloudAwsTemplateTestRef(properties("VolumeAttachment")["VolumeId"], name("Volume")) {
			return errors.New("VolumeAttachment must attach the stack's data volume to its instance")
		}
	} else {
		attachments, _ := instance["Volumes"].([]any)
		if !slices.ContainsFunc(attachments, func(value any) bool {
			attachment, _ := value.(map[string]any)
			return cloudAwsTemplateTestRef(attachment["VolumeId"], name("Volume"))
		}) {
			return errors.New("the instance must attach the stack's separate data volume")
		}
	}
	network := instance
	groupField := "SecurityGroupIds"
	publicAddress := properties("Subnet")["MapPublicIpOnLaunch"]
	if interfaces, present := instance["NetworkInterfaces"]; present {
		attachments, _ := interfaces.([]any)
		if len(attachments) != 1 || instance["SubnetId"] != nil || instance["SecurityGroupIds"] != nil {
			return errors.New("the instance must use one subnet and security group binding")
		}
		network, _ = attachments[0].(map[string]any)
		if _, existing := network["NetworkInterfaceId"]; existing {
			return errors.New("the instance must declare its own egress-only network interface")
		}
		groupField = "GroupSet"
		publicAddress = network["AssociatePublicIpAddress"]
	}
	groups, _ := network[groupField].([]any)
	if len(groups) != 1 || !cloudAwsTemplateTestRef(groups[0], name("SecurityGroup")) ||
		!cloudAwsTemplateTestRef(network["SubnetId"], name("Subnet")) || publicAddress != true ||
		instance["SecurityGroups"] != nil {
		return errors.New("the instance must use the stack's egress-only group and public subnet")
	}
	for _, kind := range []string{"indexer", "indexer_enclave", "agents_enclave"} {
		if err := checkCloudAwsTemplateTestDependencies(template, resourcesByType, kind); err != nil {
			return err
		}
		if err := checkCloudAwsTemplateTestLaunch(template, instance, name("LaunchTemplate"), properties("LaunchTemplate")["LaunchTemplateData"], kind); err != nil {
			return err
		}
	}
	return nil
}

// SEV-SNP is a launch template CPU option. Check the exact selected version and any direct overrides.
func checkCloudAwsTemplateTestLaunch(template *cloudAwsTemplateTestDocument, instance map[string]any, launchName string, launchData any, kind string) error {
	indexer := kind == "indexer"
	value, known := cloudAwsTemplateTestKindValue(template, instance["LaunchTemplate"], kind)
	selection, _ := value.(map[string]any)
	version := map[string]any{"Fn::GetAtt": []any{launchName, "LatestVersionNumber"}}
	if !known || len(selection) != 2 || !cloudAwsTemplateTestRef(selection["LaunchTemplateId"], launchName) ||
		!reflect.DeepEqual(selection["Version"], version) {
		return errors.New("the instance must use the stack's launch template and its latest version")
	}
	value, known = cloudAwsTemplateTestKindValue(template, launchData, kind)
	launch, ok := value.(map[string]any)
	if !known || !ok {
		return errors.New("the stack's launch template data must resolve for every Kind")
	}
	for _, key := range []string{"NetworkInterfaces", "SecurityGroupIds", "SecurityGroups", "SubnetId"} {
		value, known := cloudAwsTemplateTestKindValue(template, launch[key], kind)
		if !known || cloudAwsTemplateTestHasValue(value) {
			return errors.New("the launch template must leave the checked network binding to its instance")
		}
	}

	override, overrideKnown := cloudAwsTemplateTestKindValue(template, instance["CpuOptions"], kind)
	options, optionsKnown := cloudAwsTemplateTestKindValue(template, launch["CpuOptions"], kind)
	cpu, _ := options.(map[string]any)
	snp, snpKnown := cloudAwsTemplateTestKindValue(template, cpu["AmdSevSnp"], kind)
	if !overrideKnown || !optionsKnown || !snpKnown {
		return errors.New("CPU options must resolve for every Kind")
	}
	if cloudAwsTemplateTestHasValue(override) {
		direct, isObject := override.(map[string]any)
		if !isObject {
			return errors.New("the instance CPU override must use supported properties")
		}
		for key := range direct {
			if key != "CoreCount" && key != "ThreadsPerCore" {
				return errors.New("the instance CPU override must use supported properties")
			}
		}
		for _, key := range []string{"CoreCount", "ThreadsPerCore"} {
			value, known := cloudAwsTemplateTestKindValue(template, direct[key], kind)
			if !known || !cloudAwsTemplateTestHasValue(value) {
				return errors.New("the instance CPU override requires CoreCount and ThreadsPerCore together")
			}
		}
		if !indexer {
			return errors.New("an enclave's instance CPU options must preserve the launch template settings")
		}
	}
	if !indexer && snp != "enabled" {
		return errors.New("enclaves must enable SEV-SNP in the launch template")
	}
	if indexer && cloudAwsTemplateTestHasValue(snp) && snp != "disabled" {
		return errors.New("the plain indexer must use ordinary EC2 CPU options")
	}

	metadataFound, userDataFound := false, false
	for _, properties := range []map[string]any{instance, launch} {
		value, known := cloudAwsTemplateTestKindValue(template, properties["MetadataOptions"], kind)
		if !known {
			return errors.New("instance metadata must resolve for every Kind")
		}
		if cloudAwsTemplateTestHasValue(value) {
			metadata, _ := value.(map[string]any)
			if metadata["HttpTokens"] != "required" || (metadata["HttpEndpoint"] != nil && metadata["HttpEndpoint"] != "enabled") {
				return errors.New("instance metadata must be enabled and require IMDSv2")
			}
			metadataFound = true
		}
		if indexer {
			value, known := cloudAwsTemplateTestKindValue(template, properties["UserData"], kind)
			if !known {
				return errors.New("the plain indexer's user data must resolve")
			}
			if cloudAwsTemplateTestHasValue(value) {
				userData, _ := value.(map[string]any)
				plain, known := cloudAwsTemplateTestKindValue(template, userData["Fn::Base64"], kind)
				if !known || len(userData) != 1 || !cloudAwsTemplateTestRef(plain, "Invite") {
					return errors.New("the plain indexer's user data must carry the raw invite")
				}
				userDataFound = true
			}
		}
	}
	if !metadataFound {
		return errors.New("instance metadata must be enabled and require IMDSv2")
	}
	if indexer && !userDataFound {
		return errors.New("the plain indexer's user data must carry the raw invite")
	}
	return nil
}

func cloudAwsTemplateTestHasValue(value any) bool {
	return value != nil && !cloudAwsTemplateTestRef(value, "AWS::NoValue")
}

// Resolves Fn::If for the selected Kind when its condition is supported by the source check.
func cloudAwsTemplateTestKindValue(template *cloudAwsTemplateTestDocument, value any, kind string) (any, bool) {
	for {
		object, _ := value.(map[string]any)
		conditional, found := object["Fn::If"]
		if !found {
			return value, true
		}
		branches, _ := conditional.([]any)
		if len(object) != 1 || len(branches) != 3 {
			return nil, false
		}
		name, _ := branches[0].(string)
		takeFirst, known := cloudAwsTemplateTestCondition(template.Conditions[name], kind)
		if !known {
			return nil, false
		}
		value = branches[2]
		if takeFirst {
			value = branches[1]
		}
	}
}

// Supports direct string equality on Kind or literals, and negation of such an expression.
func cloudAwsTemplateTestCondition(value any, kind string) (bool, bool) {
	object, _ := value.(map[string]any)
	if len(object) != 1 {
		return false, false
	}
	if equals, _ := object["Fn::Equals"].([]any); len(equals) == 2 {
		operand := func(value any) (string, bool) {
			if cloudAwsTemplateTestRef(value, "Kind") {
				return kind, true
			}
			text, ok := value.(string)
			return text, ok
		}
		left, leftKnown := operand(equals[0])
		right, rightKnown := operand(equals[1])
		return left == right, leftKnown && rightKnown
	}
	if not, _ := object["Fn::Not"].([]any); len(not) == 1 {
		result, known := cloudAwsTemplateTestCondition(not[0], kind)
		return !result, known
	}
	return false, false
}

func cloudAwsTemplateTestRef(value any, name string) bool {
	object, _ := value.(map[string]any)
	return len(object) == 1 && object["Ref"] == name
}

// CloudFormation omits a resource when a prerequisite is omitted. Check the graph for the selected Kind.
func checkCloudAwsTemplateTestDependencies(template *cloudAwsTemplateTestDocument, roots map[string]string, kind string) error {
	finished, visiting := map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if finished[name] {
			return nil
		}
		if visiting[name] {
			return fmt.Errorf("circular CloudFormation dependency at %s", name)
		}
		resource, found := template.Resources[name]
		if !found {
			return fmt.Errorf("unknown CloudFormation dependency %s", name)
		}
		if len(resource.Condition) != 0 {
			var condition string
			if err := json.Unmarshal(resource.Condition, &condition); err != nil || condition == "" {
				return fmt.Errorf("%s has an invalid resource condition", name)
			}
			active, known := cloudAwsTemplateTestCondition(template.Conditions[condition], kind)
			if !known || !active {
				return fmt.Errorf("the stack's %s must exist for every Kind that requires %s, including %s", resource.Type, name, kind)
			}
		}
		visiting[name] = true
		if len(resource.DependsOn) != 0 {
			var dependencies []string
			var one string
			if err := json.Unmarshal(resource.DependsOn, &one); err == nil && one != "" {
				dependencies = []string{one}
			} else if err := json.Unmarshal(resource.DependsOn, &dependencies); err != nil || dependencies == nil {
				return fmt.Errorf("%s has an invalid DependsOn", name)
			}
			for _, dependency := range dependencies {
				if err := visit(dependency); err != nil {
					return err
				}
			}
		}
		if err := checkCloudAwsTemplateTestReferences(template, resource.Properties, kind, func(target string) error {
			if _, found := template.Resources[target]; found {
				return visit(target)
			}
			return nil
		}); err != nil {
			return err
		}
		visiting[name], finished[name] = false, true
		return nil
	}
	for _, root := range roots {
		if err := visit(root); err != nil {
			return err
		}
	}
	return nil
}

// Ref, GetAtt and Sub establish implicit prerequisites. Walk the selected Fn::If branch.
func checkCloudAwsTemplateTestReferences(template *cloudAwsTemplateTestDocument, value any, kind string, reference func(string) error) error {
	selected, known := cloudAwsTemplateTestKindValue(template, value, kind)
	if !known {
		return fmt.Errorf("cannot resolve a required resource property for %s", kind)
	}
	walk := func(value any) error { return checkCloudAwsTemplateTestReferences(template, value, kind, reference) }
	switch object := selected.(type) {
	case []any:
		for _, child := range object {
			if err := walk(child); err != nil {
				return err
			}
		}
	case map[string]any:
		for key, child := range object {
			var dependency string
			switch key {
			case "Ref":
				dependency, _ = child.(string)
			case "Fn::GetAtt":
				switch path := child.(type) {
				case string:
					if name, attribute, found := strings.Cut(path, "."); found && attribute != "" {
						dependency = name
					}
				case []any:
					if len(path) == 2 {
						if attribute, _ := path[1].(string); attribute != "" {
							dependency, _ = path[0].(string)
						}
					}
				}
			case "Fn::Sub":
				if err := checkCloudAwsTemplateTestSubReferences(child, walk, reference); err != nil {
					return err
				}
				continue
			case "Fn::Transform":
				return errors.New("a property transform obscures the stack's dependencies")
			default:
				if err := walk(child); err != nil {
					return err
				}
				continue
			}
			if dependency == "" {
				return fmt.Errorf("invalid CloudFormation %s dependency", key)
			}
			if err := reference(dependency); err != nil {
				return err
			}
		}
	}
	return nil
}

// Sub's explicit variables override its implicit references. Escaped substitutions are literal text.
func checkCloudAwsTemplateTestSubReferences(value any, walk func(any) error, reference func(string) error) error {
	text, isString := value.(string)
	var variables map[string]any
	if !isString {
		parts, _ := value.([]any)
		if len(parts) != 2 {
			return errors.New("invalid CloudFormation Fn::Sub")
		}
		text, isString = parts[0].(string)
		variables, _ = parts[1].(map[string]any)
		if !isString || variables == nil {
			return errors.New("invalid CloudFormation Fn::Sub variables")
		}
		for _, variable := range variables {
			if err := walk(variable); err != nil {
				return err
			}
		}
	}
	for {
		_, tail, found := strings.Cut(text, "${")
		if !found {
			return nil
		}
		variable, remaining, ended := strings.Cut(tail, "}")
		if !ended || variable == "" {
			return errors.New("invalid CloudFormation Fn::Sub placeholder")
		}
		text = remaining
		if _, explicit := variables[variable]; explicit || strings.HasPrefix(variable, "!") {
			continue
		}
		resource, _, _ := strings.Cut(variable, ".")
		if err := reference(resource); err != nil {
			return err
		}
	}
}

// The JSON decoder normally accepts duplicate keys, which can conceal a contradictory resource or property.
func checkCloudAwsTemplateTestJson(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			if seen[name] {
				return fmt.Errorf("duplicate CloudFormation field %q", name)
			}
			seen[name] = true
			if err := checkCloudAwsTemplateTestJson(decoder); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for decoder.More() {
			if err := checkCloudAwsTemplateTestJson(decoder); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = decoder.Token()
	return err
}

// The fixture is a structural projection with neither AMIs nor IAM policy.
const cloudAwsTemplateTestFixture = `{
  "Parameters": {
    "Bootstrap": {}, "Nonce": {}, "Invite": {}, "DeviceCa": {},
    "InstanceType": {}, "DataDiskGiB": {},
    "Kind": {"AllowedValues": ["indexer", "indexer_enclave", "agents_enclave"]}
  },
  "Conditions": {
    "Plain": {"Fn::Equals": [{"Ref": "Kind"}, "indexer"]},
    "Agents": {"Fn::Equals": [{"Ref": "Kind"}, "agents_enclave"]}
  },
  "Resources": {
    "Network": {"Type": "AWS::EC2::VPC"},
    "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {"VpcId": {"Ref": "Network"}, "MapPublicIpOnLaunch": true}},
    "Gateway": {"Type": "AWS::EC2::InternetGateway"},
    "GatewayAttachment": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {"VpcId": {"Ref": "Network"}, "InternetGatewayId": {"Ref": "Gateway"}}},
    "Routes": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Network"}}},
    "Egress": {"Type": "AWS::EC2::Route", "Properties": {"RouteTableId": {"Ref": "Routes"}, "GatewayId": {"Ref": "Gateway"}, "DestinationCidrBlock": "0.0.0.0/0"}},
    "SubnetRoutes": {"Type": "AWS::EC2::SubnetRouteTableAssociation", "Properties": {"RouteTableId": {"Ref": "Routes"}, "SubnetId": {"Ref": "Subnet"}}},
    "EgressOnly": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"VpcId": {"Ref": "Network"}, "SecurityGroupIngress": []}},
    "PlainProfile": {"Type": "AWS::IAM::InstanceProfile", "Condition": "Plain"},
    "AgentsProfile": {"Type": "AWS::IAM::InstanceProfile", "Condition": "Agents"},
    "NeedsPlainProfile": {"Type": "AWS::IAM::Role", "DependsOn": ["PlainProfile"]},
    "Launch": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {"LaunchTemplateData": {
      "CpuOptions": {"AmdSevSnp": {"Fn::If": ["Plain", {"Ref": "AWS::NoValue"}, "enabled"]}}
    }}},
    "Vm": {"Type": "AWS::EC2::Instance", "Properties": {
      "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Launch"}, "Version": {"Fn::GetAtt": ["Launch", "LatestVersionNumber"]}},
      "SubnetId": {"Ref": "Subnet"}, "SecurityGroupIds": [{"Ref": "EgressOnly"}],
      "MetadataOptions": {"HttpTokens": "required"},
      "UserData": {"Fn::Base64": {"Fn::If": ["Plain", {"Ref": "Invite"}, "fixture enclave data"]}}
    }},
    "Data": {"Type": "AWS::EC2::Volume", "Properties": {"Size": {"Ref": "DataDiskGiB"}}},
    "DataAttachment": {"Type": "AWS::EC2::VolumeAttachment", "Properties": {"InstanceId": {"Ref": "Vm"}, "VolumeId": {"Ref": "Data"}}}
  }
}`

func TestCloudAwsTemplateStructuralContractFixtures(t *testing.T) {
	if err := checkCloudAwsTemplateTestDocument([]byte(cloudAwsTemplateTestFixture)); err != nil {
		t.Fatalf("the direct stack fixture failed structural validation: %v", err)
	}
	var alternate map[string]any
	if err := json.Unmarshal([]byte(cloudAwsTemplateTestFixture), &alternate); err != nil {
		t.Fatal(err)
	}
	resources := alternate["Resources"].(map[string]any)
	delete(resources, "DataAttachment")
	vm := resources["Vm"].(map[string]any)["Properties"].(map[string]any)
	delete(vm, "SubnetId")
	delete(vm, "SecurityGroupIds")
	vm["NetworkInterfaces"] = []any{map[string]any{
		"SubnetId": map[string]any{"Ref": "Subnet"}, "GroupSet": []any{map[string]any{"Ref": "EgressOnly"}},
		"AssociatePublicIpAddress": true,
	}}
	vm["Volumes"] = []any{map[string]any{"VolumeId": map[string]any{"Ref": "Data"}}}
	launch := resources["Launch"].(map[string]any)["Properties"].(map[string]any)["LaunchTemplateData"].(map[string]any)
	launch["MetadataOptions"] = vm["MetadataOptions"]
	launch["UserData"] = vm["UserData"]
	delete(vm, "MetadataOptions")
	delete(vm, "UserData")
	vm["CpuOptions"] = map[string]any{"Fn::If": []any{"Plain", map[string]any{"CoreCount": 1, "ThreadsPerCore": 1}, map[string]any{"Ref": "AWS::NoValue"}}}
	vm["IamInstanceProfile"] = map[string]any{"Fn::If": []any{"Plain", map[string]any{"Ref": "PlainProfile"},
		map[string]any{"Fn::If": []any{"Agents", map[string]any{"Ref": "AgentsProfile"}, map[string]any{"Ref": "AWS::NoValue"}}}}}
	encoded, err := json.Marshal(alternate)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCloudAwsTemplateTestDocument(encoded); err != nil {
		t.Fatalf("the alternate direct stack fixture failed structural validation: %v", err)
	}
	vm["NetworkInterfaces"].([]any)[0].(map[string]any)["NetworkInterfaceId"] = "eni-synthetic"
	encoded, err = json.Marshal(alternate)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCloudAwsTemplateTestDocument(encoded); err == nil || !strings.Contains(err.Error(), "own egress-only network interface") {
		t.Fatalf("expected rejection of a pre-existing network interface, got %v", err)
	}
	for _, test := range []struct {
		name        string
		before      string
		after       string
		wantMessage string
	}{
		{name: "inline ingress", before: `"SecurityGroupIngress": []`, after: `"SecurityGroupIngress": [{"IpProtocol":"-1","CidrIp":"0.0.0.0/0"}]`, wantMessage: "declares ingress"},
		{name: "separate ingress", before: `"Network": {"Type": "AWS::EC2::VPC"},`, after: `"Network": {"Type": "AWS::EC2::VPC"}, "Ingress":{"Type":"AWS::EC2::SecurityGroupIngress"},`, wantMessage: "declares an ingress rule"},
		{name: "NAT gateway", before: `"Network": {"Type": "AWS::EC2::VPC"},`, after: `"Network": {"Type": "AWS::EC2::VPC"}, "Nat":{"Type":"AWS::EC2::NatGateway"},`, wantMessage: "declares a NAT gateway"},
		{name: "separate network interface", before: `"Network": {"Type": "AWS::EC2::VPC"},`, after: `"Network": {"Type": "AWS::EC2::VPC"}, "ExtraInterface":{"Type":"AWS::EC2::NetworkInterface","Properties":{"GroupSet":["sg-synthetic"]}},`, wantMessage: "bind network interfaces directly"},
		{name: "separate network interface attachment", before: `"Network": {"Type": "AWS::EC2::VPC"},`, after: `"Network": {"Type": "AWS::EC2::VPC"}, "ExtraInterface":{"Type":"AWS::EC2::NetworkInterfaceAttachment","Properties":{"NetworkInterfaceId":"eni-synthetic","InstanceId":{"Ref":"Vm"}}},`, wantMessage: "bind network interfaces directly"},
		{name: "external security group", before: `"SecurityGroupIds": [{"Ref": "EgressOnly"}]`, after: `"SecurityGroupIds": ["sg-synthetic"]`, wantMessage: "egress-only group"},
		{name: "external launch binding", before: `"LaunchTemplateId": {"Ref": "Launch"}`, after: `"LaunchTemplateId": "lt-synthetic"`, wantMessage: "stack's launch template and its latest version"},
		{name: "unbound launch version", before: `"Fn::GetAtt": ["Launch", "LatestVersionNumber"]`, after: `"Fn::GetAtt": ["Launch", "DefaultVersionNumber"]`, wantMessage: "stack's launch template and its latest version"},
		{name: "launch template network override", before: `"LaunchTemplateData": {`, after: `"LaunchTemplateData": {"SecurityGroupIds": ["sg-synthetic"],`, wantMessage: "leave the checked network binding"},
		{name: "external route", before: `"GatewayId": {"Ref": "Gateway"}`, after: `"GatewayId": {"Ref": "OtherGateway"}`, wantMessage: "Route.GatewayId"},
		{name: "IMDSv1 allowed", before: `"HttpTokens": "required"`, after: `"HttpTokens": "optional"`, wantMessage: "require IMDSv2"},
		{name: "VM metadata disabled", before: `"HttpTokens": "required"`, after: `"HttpTokens": "required", "HttpEndpoint": "disabled"`, wantMessage: "require IMDSv2"},
		{name: "conflicting token settings", before: `"HttpTokens": "required"`, after: `"HttpTokens": "optional", "HttpTokens": "required"`, wantMessage: "duplicate CloudFormation field"},
		{name: "SEV-SNP disabled on enclaves", before: `{"Ref": "AWS::NoValue"}, "enabled"`, after: `{"Ref": "AWS::NoValue"}, "disabled"`, wantMessage: "enclaves must enable SEV-SNP"},
		{name: "SEV-SNP enabled on a plain indexer", before: `{"Ref": "AWS::NoValue"}, "enabled"`, after: `"enabled", "enabled"`, wantMessage: "ordinary EC2 CPU options"},
		{name: "unsupported direct CPU option", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"AmdSevSnp":"enabled"},`, wantMessage: "instance CPU override must use supported properties"},
		{name: "missing direct CPU core count", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"ThreadsPerCore": 1},`, wantMessage: "requires CoreCount and ThreadsPerCore together"},
		{name: "missing direct CPU thread count", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1},`, wantMessage: "requires CoreCount and ThreadsPerCore together"},
		{name: "conditional omission of direct CPU thread count", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": {"Fn::If": ["Plain", {"Ref": "AWS::NoValue"}, 1]}},`, wantMessage: "requires CoreCount and ThreadsPerCore together"},
		{name: "direct CPU override for enclaves", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 1},`, wantMessage: "must preserve the launch template settings"},
		{name: "wrong plain user data", before: `["Plain", {"Ref": "Invite"}, "fixture enclave data"]`, after: `["Plain", {"Ref": "Nonce"}, "fixture enclave data"]`, wantMessage: "raw invite"},
		{name: "conditional instance", before: `"Vm": {"Type": "AWS::EC2::Instance",`, after: `"Vm": {"Type": "AWS::EC2::Instance", "Condition": "Plain",`, wantMessage: "AWS::EC2::Instance must exist for every Kind"},
		{name: "conditional launch template", before: `"Launch": {"Type": "AWS::EC2::LaunchTemplate",`, after: `"Launch": {"Type": "AWS::EC2::LaunchTemplate", "Condition": "Plain",`, wantMessage: "AWS::EC2::LaunchTemplate must exist for every Kind"},
		{name: "conditional data attachment", before: `"DataAttachment": {"Type": "AWS::EC2::VolumeAttachment",`, after: `"DataAttachment": {"Type": "AWS::EC2::VolumeAttachment", "Condition": "Plain",`, wantMessage: "AWS::EC2::VolumeAttachment must exist for every Kind"},
		{name: "transitive conditional prerequisite", before: `"Vm": {"Type": "AWS::EC2::Instance",`, after: `"Vm": {"Type": "AWS::EC2::Instance", "DependsOn": "NeedsPlainProfile",`, wantMessage: "every Kind that requires PlainProfile"},
		{name: "conditional Ref prerequisite", before: `"MetadataOptions": {"HttpTokens": "required"},`, after: `"MetadataOptions": {"HttpTokens": "required"}, "IamInstanceProfile": {"Ref": "PlainProfile"},`, wantMessage: "every Kind that requires PlainProfile"},
		{name: "conditional GetAtt prerequisite", before: `"LaunchTemplateData": {`, after: `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::GetAtt":["PlainProfile","Arn"]}},`, wantMessage: "every Kind that requires PlainProfile"},
		{name: "conditional Sub prerequisite", before: `"LaunchTemplateData": {`, after: `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::Sub":"${PlainProfile.Arn}"}},`, wantMessage: "every Kind that requires PlainProfile"},
		{name: "conditional Sub variable prerequisite", before: `"LaunchTemplateData": {`, after: `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::Sub":["${Profile}",{"Profile":{"Ref":"PlainProfile"}}]}},`, wantMessage: "every Kind that requires PlainProfile"},
		{name: "VM and data disk wiring", before: `"VolumeId": {"Ref": "Data"}`, after: `"VolumeId": {"Ref": "SomeOtherVolume"}`, wantMessage: "VolumeAttachment must attach"},
	} {
		encoded := strings.Replace(cloudAwsTemplateTestFixture, test.before, test.after, 1)
		if encoded == cloudAwsTemplateTestFixture {
			t.Fatalf("%s did not alter the source fixture", test.name)
		}
		if err := checkCloudAwsTemplateTestDocument([]byte(encoded)); err == nil || !strings.Contains(err.Error(), test.wantMessage) {
			t.Fatalf("%s: expected %q, got %v", test.name, test.wantMessage, err)
		}
	}
}

// The embedded template, decoded, after checking it is the file the release pipeline publishes.
func cloudAwsTestTemplate(t *testing.T) map[string]any {
	t.Helper()
	onDisk, err := os.ReadFile("cloud_aws_stack.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, cloudAwsStackTemplate) {
		t.Fatal("the embedded template is not cloud_aws_stack.json")
	}
	template := map[string]any{}
	if err := json.Unmarshal(cloudAwsStackTemplate, &template); err != nil {
		t.Fatal(err)
	}
	return template
}

// value with each Fn::If taken by conditions and each AWS::NoValue dropped, as CloudFormation resolves them. A
// condition the caller did not name fails the test.
func cloudAwsTestResolve(t *testing.T, value any, conditions map[string]bool) any {
	t.Helper()
	switch typed := value.(type) {
	case map[string]any:
		if branches, found := typed["Fn::If"].([]any); found && len(typed) == 1 && len(branches) == 3 {
			name, _ := branches[0].(string)
			taken, known := conditions[name]
			if !known {
				t.Fatalf("condition %q is not resolved by this test", name)
			}
			if taken {
				return cloudAwsTestResolve(t, branches[1], conditions)
			}
			return cloudAwsTestResolve(t, branches[2], conditions)
		}
		resolved := map[string]any{}
		for key, child := range typed {
			if child := cloudAwsTestResolve(t, child, conditions); !cloudAwsTemplateTestRef(child, "AWS::NoValue") {
				resolved[key] = child
			}
		}
		return resolved
	case []any:
		resolved := []any{}
		for _, child := range typed {
			if child := cloudAwsTestResolve(t, child, conditions); !cloudAwsTemplateTestRef(child, "AWS::NoValue") {
				resolved = append(resolved, child)
			}
		}
		return resolved
	}
	return value
}

// The stack id as the template computes it from the stack's name, ur-<id>: what follows ur-, which no id's hex holds.
var cloudAwsTestStackIdExpression = map[string]any{"Fn::Select": []any{float64(1),
	map[string]any{"Fn::Split": []any{"ur-", map[string]any{"Ref": "AWS::StackName"}}}}}

// A resource's properties, resolved under conditions.
func cloudAwsTestProperties(t *testing.T, template map[string]any, name string, conditions map[string]bool) map[string]any {
	t.Helper()
	resource, found := template["Resources"].(map[string]any)[name].(map[string]any)
	if !found {
		t.Fatalf("the template has no %s", name)
	}
	properties, _ := cloudAwsTestResolve(t, resource["Properties"], conditions).(map[string]any)
	return properties
}

func TestCloudAwsTemplateNoIngress(t *testing.T) {
	template := cloudAwsTestTemplate(t)
	if err := checkCloudAwsTemplateTestDocument(cloudAwsStackTemplate); err != nil {
		t.Fatalf("the release template fails the structural contract: %v", err)
	}
	allowed := []string{"AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::InternetGateway", "AWS::EC2::VPCGatewayAttachment",
		"AWS::EC2::RouteTable", "AWS::EC2::Route", "AWS::EC2::SubnetRouteTableAssociation", "AWS::EC2::SecurityGroup",
		"AWS::EC2::LaunchTemplate", "AWS::EC2::Instance", "AWS::EC2::Volume", "AWS::EC2::VolumeAttachment",
		"AWS::IAM::Role", "AWS::RolesAnywhere::TrustAnchor", "AWS::RolesAnywhere::Profile"}
	for name, resource := range template["Resources"].(map[string]any) {
		if kind := resource.(map[string]any)["Type"].(string); !slices.Contains(allowed, kind) {
			t.Errorf("%s is a %s, which the stack does not make", name, kind)
		}
	}
	for _, kind := range []string{"indexer", "indexer_enclave", "agents_enclave"} {
		conditions := map[string]bool{"Plain": kind == "indexer", "Attributes": true, "AnchorsByTag": true}
		group := cloudAwsTestProperties(t, template, "EgressOnly", conditions)
		if ingress := group["SecurityGroupIngress"].([]any); len(ingress) != 0 {
			t.Errorf("%s: the security group admits %v", kind, ingress)
		}
		egress := group["SecurityGroupEgress"].([]any)
		if len(egress) != 1 || egress[0].(map[string]any)["IpProtocol"] != "-1" {
			t.Errorf("%s: egress %v", kind, egress)
		}
		// no instance profile, so no AWS credential reaches the VM (FI-35)
		for _, name := range []string{"Vm", "Launch"} {
			if strings.Contains(fmt.Sprint(cloudAwsTestProperties(t, template, name, conditions)), "IamInstanceProfile") {
				t.Errorf("%s: %s gives the VM an instance profile", kind, name)
			}
		}
	}
	// the data disk outlives the VM and the stack (EPC-10)
	data := template["Resources"].(map[string]any)["Data"].(map[string]any)
	if data["DeletionPolicy"] != "Retain" || data["UpdateReplacePolicy"] != "Retain" {
		t.Errorf("the data disk's policies %v and %v", data["DeletionPolicy"], data["UpdateReplacePolicy"])
	}
}

// One statement of the role's policy as the test compares it: its actions, resource and condition.
type cloudAwsTestStatement struct {
	actions   []string
	resource  any
	condition any
}

func TestCloudAwsTemplateScopeMatchesDesign(t *testing.T) {
	template := cloudAwsTestTemplate(t)
	instances := map[string]any{"Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:instance/*"}
	volumes := map[string]any{"Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:volume/*"}
	anchors := map[string]any{"Fn::Sub": "arn:${AWS::Partition}:rolesanywhere:${AWS::Region}:${AWS::AccountId}:trust-anchor/*"}
	tagged := map[string]any{"StringEquals": map[string]any{"aws:ResourceTag/ur:stack": cloudAwsTestStackIdExpression}}
	types := []any{"m6a.large", "m6a.xlarge", "m6a.2xlarge"}
	for _, attributes := range []bool{true, false} {
		for _, anchorsByTag := range []bool{true, false} {
			conditions := map[string]bool{"Plain": true, "Attributes": attributes, "AnchorsByTag": anchorsByTag}
			role := cloudAwsTestProperties(t, template, "Role", conditions)

			// §11.3: the role trusts rolesanywhere.amazonaws.com on aws:SourceAccount and the issuer's OU
			trust := role["AssumeRolePolicyDocument"].(map[string]any)["Statement"].([]any)
			wantTrust := map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Service": "rolesanywhere.amazonaws.com"},
				"Action":    []any{"sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"},
				"Condition": map[string]any{"StringEquals": map[string]any{
					"aws:SourceAccount":              map[string]any{"Ref": "AWS::AccountId"},
					"aws:PrincipalTag/x509Issuer/OU": cloudAwsTestStackIdExpression,
				}},
			}
			if len(trust) != 1 || !reflect.DeepEqual(trust[0], wantTrust) {
				t.Errorf("the role's trust: %v", trust)
			}

			policies := role["Policies"].([]any)
			if len(policies) != 1 || role["ManagedPolicyArns"] != nil || role["PermissionsBoundary"] != nil {
				t.Fatalf("the role has more than its one inline policy")
			}
			got := []cloudAwsTestStatement{}
			for _, statement := range policies[0].(map[string]any)["PolicyDocument"].(map[string]any)["Statement"].([]any) {
				statement := statement.(map[string]any)
				if statement["Effect"] != "Allow" || statement["NotAction"] != nil || statement["NotResource"] != nil {
					t.Fatalf("an unexpected statement form: %v", statement)
				}
				actions := []string{}
				for _, action := range statement["Action"].([]any) {
					actions = append(actions, action.(string))
				}
				got = append(got, cloudAwsTestStatement{actions: actions, resource: statement["Resource"],
					condition: statement["Condition"]})
			}

			// §11.3's scope, exactly, with QD-1542's user data for a restart's invite
			want := []cloudAwsTestStatement{{
				actions:  []string{"ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances", "ec2:GetConsoleOutput"},
				resource: instances, condition: tagged,
			}}
			if attributes {
				want = append(want, cloudAwsTestStatement{
					actions: []string{"ec2:ModifyInstanceAttribute"}, resource: instances,
					condition: map[string]any{"StringEquals": map[string]any{
						"aws:ResourceTag/ur:stack":   cloudAwsTestStackIdExpression,
						"ec2:Attribute/InstanceType": types,
					}},
				}, cloudAwsTestStatement{
					actions: []string{"ec2:ModifyInstanceAttribute"}, resource: instances,
					condition: map[string]any{
						"StringEquals": map[string]any{"aws:ResourceTag/ur:stack": cloudAwsTestStackIdExpression},
						"Null":         map[string]any{"ec2:Attribute/UserData": "false"},
					},
				})
			}
			want = append(want,
				cloudAwsTestStatement{actions: []string{"ec2:ModifyVolume", "ec2:DeleteVolume"}, resource: volumes,
					condition: tagged},
				cloudAwsTestStatement{actions: []string{"ec2:Describe*"}, resource: "*"},
				cloudAwsTestStatement{actions: []string{"cloudformation:DescribeStacks"}, resource: map[string]any{
					"Fn::Sub": "arn:${AWS::Partition}:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"}},
			)
			anchorActions := []string{"rolesanywhere:GetTrustAnchor", "rolesanywhere:UpdateTrustAnchor",
				"rolesanywhere:DisableTrustAnchor", "rolesanywhere:DeleteTrustAnchor"}
			if anchorsByTag {
				want = append(want, cloudAwsTestStatement{
					actions: []string{"rolesanywhere:CreateTrustAnchor"}, resource: anchors,
					condition: map[string]any{
						"StringEquals":              map[string]any{"aws:RequestTag/ur:stack": cloudAwsTestStackIdExpression},
						"ForAllValues:StringEquals": map[string]any{"aws:TagKeys": []any{"ur:stack"}},
					},
				}, cloudAwsTestStatement{actions: anchorActions, resource: anchors, condition: tagged})
			} else {
				// the fallback: every trust anchor in the account's region, which the wizard says
				want = append(want,
					cloudAwsTestStatement{actions: []string{"rolesanywhere:CreateTrustAnchor"}, resource: anchors},
					cloudAwsTestStatement{actions: anchorActions, resource: anchors})
			}
			want = append(want, cloudAwsTestStatement{actions: []string{"rolesanywhere:ListTrustAnchors"}, resource: "*"})
			if len(got) != len(want) {
				t.Fatalf("attributes %v, anchors by tag %v: %d statements, want %d", attributes, anchorsByTag, len(got),
					len(want))
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Errorf("attributes %v, anchors by tag %v, statement %d:\n got %+v\nwant %+v", attributes,
						anchorsByTag, i, got[i], want[i])
				}
			}
		}
	}

	// the device's identity: its CA as the anchor's one certificate, a 900 s profile for the role alone
	conditions := map[string]bool{"Plain": true, "Attributes": true, "AnchorsByTag": true}
	anchor := cloudAwsTestProperties(t, template, "Anchor", conditions)
	wantSource := map[string]any{"SourceType": "CERTIFICATE_BUNDLE", "SourceData": map[string]any{
		"X509CertificateData": map[string]any{"Fn::Join": []any{"", []any{"-----BEGIN CERTIFICATE-----\n",
			map[string]any{"Ref": "DeviceCa"}, "\n-----END CERTIFICATE-----\n"}}}}}
	if !reflect.DeepEqual(anchor["Source"], wantSource) || anchor["Enabled"] != true {
		t.Errorf("the trust anchor: %v", anchor)
	}
	profile := cloudAwsTestProperties(t, template, "Profile", conditions)
	if profile["DurationSeconds"] != DefaultCloudSettings().TokenLifetime.Seconds() ||
		!reflect.DeepEqual(profile["RoleArns"], []any{map[string]any{"Fn::GetAtt": []any{"Role", "Arn"}}}) ||
		profile["ManagedPolicyArns"] != nil || profile["SessionPolicy"] != nil {
		t.Errorf("the profile: %v", profile)
	}
	for _, name := range []string{"Role", "Anchor", "Profile", "Vm", "Data", "Network"} {
		tags := cloudAwsTestProperties(t, template, name, conditions)["Tags"].([]any)
		if !slices.ContainsFunc(tags, func(tag any) bool {
			return reflect.DeepEqual(tag, map[string]any{"Key": cloudAwsStackTag, "Value": cloudAwsTestStackIdExpression})
		}) {
			t.Errorf("%s carries no ur:stack tag", name)
		}
	}
}

func TestCloudAwsTemplateImdsV2AndSevSnp(t *testing.T) {
	template := cloudAwsTestTemplate(t)
	settings := cloudAwsTestSettings()
	for _, kind := range []string{"indexer", "indexer_enclave", "agents_enclave"} {
		conditions := map[string]bool{"Plain": kind == "indexer", "Attributes": true, "AnchorsByTag": true}
		launch := cloudAwsTestProperties(t, template, "Launch", conditions)["LaunchTemplateData"].(map[string]any)
		wantMetadata := map[string]any{"HttpTokens": "required", "HttpEndpoint": "enabled",
			"HttpPutResponseHopLimit": float64(1), "InstanceMetadataTags": "disabled"}
		if !reflect.DeepEqual(launch["MetadataOptions"], wantMetadata) {
			t.Errorf("%s: metadata %v", kind, launch["MetadataOptions"])
		}
		cpu, _ := launch["CpuOptions"].(map[string]any)
		if kind == "indexer" && len(cpu) != 0 || kind != "indexer" && !reflect.DeepEqual(cpu, map[string]any{"AmdSevSnp": "enabled"}) {
			t.Errorf("%s: cpu options %v", kind, cpu)
		}
		userData := launch["UserData"].(map[string]any)["Fn::Base64"]
		wantUserData := any(map[string]any{"Ref": "Invite"})
		if kind != "indexer" {
			wantUserData = map[string]any{"Fn::Join": []any{"", []any{"ur-bootstrap=", map[string]any{"Ref": "Bootstrap"},
				"\nur-nonce=", map[string]any{"Ref": "Nonce"}, "\nur-invite=", map[string]any{"Ref": "Invite"}, "\n"}}}
		}
		if !reflect.DeepEqual(userData, wantUserData) {
			t.Errorf("%s: user data %v", kind, userData)
		}
		if vm := cloudAwsTestProperties(t, template, "Vm", conditions); vm["UserData"] != nil || vm["CpuOptions"] != nil {
			t.Errorf("%s: the instance overrides its launch template", kind)
		}
	}

	// the machine types the template allows are the settings' shapes', and the invite never echoes
	parameters := template["Parameters"].(map[string]any)
	allowed := []string{}
	for _, value := range parameters["InstanceType"].(map[string]any)["AllowedValues"].([]any) {
		allowed = append(allowed, value.(string))
	}
	shapes := []string{}
	for _, instanceType := range settings.offer.ShapeMachineTypes {
		shapes = append(shapes, instanceType)
	}
	slices.Sort(allowed)
	slices.Sort(shapes)
	if !slices.Equal(allowed, shapes) {
		t.Errorf("the template allows %q, the settings offer %q", allowed, shapes)
	}
	if parameters["Invite"].(map[string]any)["NoEcho"] != true {
		t.Error("the console would show the invite")
	}
	if parameters["DataDiskGiB"].(map[string]any)["MaxValue"] != float64(settings.offer.DataDiskMaxGiB) {
		t.Error("the template's largest disk is not the settings'")
	}
}

// The source names no image: every image comes from the Images mapping, which the release fills per region.
func TestCloudAwsTemplateImagesFromTheRelease(t *testing.T) {
	template := cloudAwsTestTemplate(t)
	if bytes.Contains(cloudAwsStackTemplate, []byte("ami-")) {
		t.Error("the source template names an image")
	}
	for region := range template["Mappings"].(map[string]any)["Images"].(map[string]any) {
		if cloudAwsRegionPattern.MatchString(region) {
			t.Errorf("the source template maps an image in %s", region)
		}
	}
	for _, plain := range []bool{true, false} {
		conditions := map[string]bool{"Plain": plain, "Attributes": true, "AnchorsByTag": true}
		launch := cloudAwsTestProperties(t, template, "Launch", conditions)["LaunchTemplateData"].(map[string]any)
		image := "enclave"
		if plain {
			image = "indexer"
		}
		want := map[string]any{"Fn::FindInMap": []any{"Images", map[string]any{"Ref": "AWS::Region"}, image}}
		if !reflect.DeepEqual(launch["ImageId"], want) {
			t.Errorf("plain %v: image %v", plain, launch["ImageId"])
		}
	}
	names, err := cloudAwsTemplateParameterNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.Contains(strings.ToLower(name), "image") || strings.Contains(strings.ToLower(name), "ami") {
			t.Errorf("a link could choose the image through %s", name)
		}
	}
}

func TestCloudAwsReturnUrlMatchesTemplate(t *testing.T) {
	template := cloudAwsTestTemplate(t)
	app := cloudAwsTestSettings()
	own := *app.CloudAwsSettings
	own.ReturnUrl = DefaultCloudSettings().BrowserReturnUrl
	browser := *app
	browser.CloudAwsSettings = &own
	stackName := cloudAwsStackName(NewId())
	rendered := map[string]string{}
	for name, settings := range map[string]*cloudAwsConfig{"ReturnToApp": app, "ReturnToBrowser": &browser} {
		output := template["Outputs"].(map[string]any)[name].(map[string]any)["Value"].(map[string]any)["Fn::Sub"].(string)
		if !strings.HasPrefix(output, settings.ReturnUrl+"#") {
			t.Fatalf("the template's %s goes to %q", name, output)
		}
		// rendered as CloudFormation would for a synthetic stack, the output is a link the device takes
		rendered[name] = strings.NewReplacer(
			"${AWS::AccountId}", "123456789012",
			"${AWS::Region}", "eu-west-1",
			"${AWS::StackName}", stackName,
			"${Anchor.TrustAnchorArn}", "arn:aws:rolesanywhere:eu-west-1:123456789012:trust-anchor/0f0e0d0c-0b0a-4909-8807-060504030201",
			"${Profile.ProfileArn}", "arn:aws:rolesanywhere:eu-west-1:123456789012:profile/01020304-0506-4708-8900-0a0b0c0d0e0f",
			"${Role.Arn}", "arn:aws:iam::123456789012:role/"+stackName+"-devices",
		).Replace(output)
		returned, err := cloudAwsParseReturnLink(settings, rendered[name], stackName)
		if err != nil {
			t.Fatalf("the template's own %s is refused: %v (%s)", name, err, rendered[name])
		}
		if returned.region != "eu-west-1" || returned.account != "123456789012" {
			t.Errorf("%s returned %+v", name, returned)
		}
	}
	// an app takes the page's no more than the page takes the app's
	if _, err := cloudAwsParseReturnLink(app, rendered["ReturnToBrowser"], stackName); err == nil {
		t.Error("an app took the page's link")
	}
	if _, err := cloudAwsParseReturnLink(&browser, rendered["ReturnToApp"], stackName); err == nil {
		t.Error("the page took an app's link")
	}
	role := cloudAwsTestProperties(t, template, "Role", map[string]bool{"Plain": true, "Attributes": true, "AnchorsByTag": true})
	if !reflect.DeepEqual(role["RoleName"], map[string]any{"Fn::Sub": "${AWS::StackName}-devices"}) {
		t.Errorf("the role's name %v is not the one the return link checks", role["RoleName"])
	}
}
