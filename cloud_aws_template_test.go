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
		{"Subnet", "VpcId", "VPC"},
		{"VPCGatewayAttachment", "VpcId", "VPC"},
		{"VPCGatewayAttachment", "InternetGatewayId", "InternetGateway"},
		{"RouteTable", "VpcId", "VPC"},
		{"Route", "RouteTableId", "RouteTable"},
		{"Route", "GatewayId", "InternetGateway"},
		{"SubnetRouteTableAssociation", "RouteTableId", "RouteTable"},
		{"SubnetRouteTableAssociation", "SubnetId", "Subnet"},
		{"SecurityGroup", "VpcId", "VPC"},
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
		{"inline ingress", `"SecurityGroupIngress": []`, `"SecurityGroupIngress": [{"IpProtocol":"-1","CidrIp":"0.0.0.0/0"}]`, "declares ingress"},
		{"separate ingress", `"Network": {"Type": "AWS::EC2::VPC"},`, `"Network": {"Type": "AWS::EC2::VPC"}, "Ingress":{"Type":"AWS::EC2::SecurityGroupIngress"},`, "declares an ingress rule"},
		{"NAT gateway", `"Network": {"Type": "AWS::EC2::VPC"},`, `"Network": {"Type": "AWS::EC2::VPC"}, "Nat":{"Type":"AWS::EC2::NatGateway"},`, "declares a NAT gateway"},
		{"separate network interface", `"Network": {"Type": "AWS::EC2::VPC"},`, `"Network": {"Type": "AWS::EC2::VPC"}, "ExtraInterface":{"Type":"AWS::EC2::NetworkInterface","Properties":{"GroupSet":["sg-synthetic"]}},`, "bind network interfaces directly"},
		{"separate network interface attachment", `"Network": {"Type": "AWS::EC2::VPC"},`, `"Network": {"Type": "AWS::EC2::VPC"}, "ExtraInterface":{"Type":"AWS::EC2::NetworkInterfaceAttachment","Properties":{"NetworkInterfaceId":"eni-synthetic","InstanceId":{"Ref":"Vm"}}},`, "bind network interfaces directly"},
		{"external security group", `"SecurityGroupIds": [{"Ref": "EgressOnly"}]`, `"SecurityGroupIds": ["sg-synthetic"]`, "egress-only group"},
		{"external launch binding", `"LaunchTemplateId": {"Ref": "Launch"}`, `"LaunchTemplateId": "lt-synthetic"`, "stack's launch template and its latest version"},
		{"unbound launch version", `"Fn::GetAtt": ["Launch", "LatestVersionNumber"]`, `"Fn::GetAtt": ["Launch", "DefaultVersionNumber"]`, "stack's launch template and its latest version"},
		{"launch template network override", `"LaunchTemplateData": {`, `"LaunchTemplateData": {"SecurityGroupIds": ["sg-synthetic"],`, "leave the checked network binding"},
		{"external route", `"GatewayId": {"Ref": "Gateway"}`, `"GatewayId": {"Ref": "OtherGateway"}`, "Route.GatewayId"},
		{"IMDSv1 allowed", `"HttpTokens": "required"`, `"HttpTokens": "optional"`, "require IMDSv2"},
		{"VM metadata disabled", `"HttpTokens": "required"`, `"HttpTokens": "required", "HttpEndpoint": "disabled"`, "require IMDSv2"},
		{"conflicting token settings", `"HttpTokens": "required"`, `"HttpTokens": "optional", "HttpTokens": "required"`, "duplicate CloudFormation field"},
		{"SEV-SNP disabled on enclaves", `{"Ref": "AWS::NoValue"}, "enabled"`, `{"Ref": "AWS::NoValue"}, "disabled"`, "enclaves must enable SEV-SNP"},
		{"SEV-SNP enabled on a plain indexer", `{"Ref": "AWS::NoValue"}, "enabled"`, `"enabled", "enabled"`, "ordinary EC2 CPU options"},
		{"unsupported direct CPU option", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"AmdSevSnp":"enabled"},`, "instance CPU override must use supported properties"},
		{"missing direct CPU core count", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"ThreadsPerCore": 1},`, "requires CoreCount and ThreadsPerCore together"},
		{"missing direct CPU thread count", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1},`, "requires CoreCount and ThreadsPerCore together"},
		{"conditional omission of direct CPU thread count", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": {"Fn::If": ["Plain", {"Ref": "AWS::NoValue"}, 1]}},`, "requires CoreCount and ThreadsPerCore together"},
		{"direct CPU override for enclaves", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 1},`, "must preserve the launch template settings"},
		{"wrong plain user data", `["Plain", {"Ref": "Invite"}, "fixture enclave data"]`, `["Plain", {"Ref": "Nonce"}, "fixture enclave data"]`, "raw invite"},
		{"conditional instance", `"Vm": {"Type": "AWS::EC2::Instance",`, `"Vm": {"Type": "AWS::EC2::Instance", "Condition": "Plain",`, "AWS::EC2::Instance must exist for every Kind"},
		{"conditional launch template", `"Launch": {"Type": "AWS::EC2::LaunchTemplate",`, `"Launch": {"Type": "AWS::EC2::LaunchTemplate", "Condition": "Plain",`, "AWS::EC2::LaunchTemplate must exist for every Kind"},
		{"conditional data attachment", `"DataAttachment": {"Type": "AWS::EC2::VolumeAttachment",`, `"DataAttachment": {"Type": "AWS::EC2::VolumeAttachment", "Condition": "Plain",`, "AWS::EC2::VolumeAttachment must exist for every Kind"},
		{"transitive conditional prerequisite", `"Vm": {"Type": "AWS::EC2::Instance",`, `"Vm": {"Type": "AWS::EC2::Instance", "DependsOn": "NeedsPlainProfile",`, "every Kind that requires PlainProfile"},
		{"conditional Ref prerequisite", `"MetadataOptions": {"HttpTokens": "required"},`, `"MetadataOptions": {"HttpTokens": "required"}, "IamInstanceProfile": {"Ref": "PlainProfile"},`, "every Kind that requires PlainProfile"},
		{"conditional GetAtt prerequisite", `"LaunchTemplateData": {`, `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::GetAtt":["PlainProfile","Arn"]}},`, "every Kind that requires PlainProfile"},
		{"conditional Sub prerequisite", `"LaunchTemplateData": {`, `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::Sub":"${PlainProfile.Arn}"}},`, "every Kind that requires PlainProfile"},
		{"conditional Sub variable prerequisite", `"LaunchTemplateData": {`, `"LaunchTemplateData": {"IamInstanceProfile": {"Arn":{"Fn::Sub":["${Profile}",{"Profile":{"Ref":"PlainProfile"}}]}},`, "every Kind that requires PlainProfile"},
		{"VM and data disk wiring", `"VolumeId": {"Ref": "Data"}`, `"VolumeId": {"Ref": "SomeOtherVolume"}`, "VolumeAttachment must attach"},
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
