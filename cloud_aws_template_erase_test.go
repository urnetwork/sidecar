//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What the role may delete, as the scope test compares it (cloud_aws_template_test.go): each by the stack's own tag, name
// or id, so that a device of one stack ends nothing of another, and nothing else of the person's.
func cloudAwsTestEraseStatements(tagged map[string]any) []cloudAwsTestStatement {
	named := func(pattern string) map[string]any {
		return map[string]any{"Fn::Sub": "arn:${AWS::Partition}:" + pattern}
	}
	place := "${AWS::Region}:${AWS::AccountId}:"
	return []cloudAwsTestStatement{
		{
			actions: []string{"cloudformation:DescribeStacks", "cloudformation:DescribeStackResources", "cloudformation:DeleteStack"},
			resource: []any{named("cloudformation:" + place + "stack/${AWS::StackName}/*"),
				named("cloudformation:" + place + "stack/${AWS::StackName}-*/*")},
		},
		{
			actions: []string{
				"ec2:DetachVolume", "ec2:DeleteLaunchTemplate", "ec2:DeleteSecurityGroup", "ec2:RevokeSecurityGroupEgress",
				"ec2:DisassociateRouteTable", "ec2:DeleteRoute", "ec2:DeleteRouteTable", "ec2:DetachInternetGateway",
				"ec2:DeleteInternetGateway", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteTags",
			},
			resource: named("ec2:" + place + "*/*"), condition: tagged,
		},
		{
			actions:  []string{"rolesanywhere:GetProfile", "rolesanywhere:DeleteProfile"},
			resource: named("rolesanywhere:" + place + "profile/*"), condition: tagged,
		},
		{
			actions: []string{"rolesanywhere:ListTagsForResource"},
			resource: []any{named("rolesanywhere:" + place + "profile/*"),
				named("rolesanywhere:" + place + "trust-anchor/*")},
		},
		{
			actions:  []string{"iam:DeleteRolePolicy", "iam:DeleteRole"},
			resource: named("iam::${AWS::AccountId}:role/${AWS::StackName}-devices"),
		},
	}
}
