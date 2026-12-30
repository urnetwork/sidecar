//go:build !ios_extension

// One line of what a change of the access rules gives or takes (acl_policy_effect.go), which a device's log keeps too
// (config_rules_taken.go). Every leg but the ios_extension ones, which compare no rules.

package sidecar

// One group of people and devices, and what they gain or lose.
type AclPolicyEffect struct {
	Gains bool `json:"gains,omitempty"`
	// an AclPolicyEffect* value
	Kind string `json:"kind"`
	// whole people, and single devices: a tagged one, or some of a person's. A tag's owners and approvers are people
	// alone, also ones who have no device.
	Members []Id `json:"members,omitempty"`
	Devices []Id `json:"devices,omitempty"`
	// of reach and route
	ToMembers []Id `json:"to_members,omitempty"`
	ToDevices []Id `json:"to_devices,omitempty"`
	// of resource, ask, tag, approve and approve_own, as §8.4 writes it
	To      string   `json:"to,omitempty"`
	Actions []string `json:"actions,omitempty"`
	// the ports gained or lost, none for every port, and for the end of an approved access whose ports don't open here
	Ports []string `json:"ports,omitempty"`
}
