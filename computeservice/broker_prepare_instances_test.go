package computeservice

import (
	"math"
	"reflect"
	"testing"
)

func testComputePrepareInstances() ([]*ComputeInstanceKey, computePrepareInstanceLimits) {
	return []*ComputeInstanceKey{
		{InstanceId: "b2", E2ePublicKey: []byte{0, 255, 7}, Nonces: []string{"same", "next"}, LoadHint: 2.25},
		{InstanceId: "a1", E2ePublicKey: []byte{127, 2}, Nonces: []string{"same"}},
	}, computePrepareInstanceLimits{
		InstanceMaxCount:         2,
		InstanceIdMaxByteCount:   2,
		E2ePublicKeyMaxByteCount: 3,
		NonceMaxCount:            2,
		NonceMaxByteCount:        4,
		ValueMaxByteCount:        21,
	}
}

func TestComputePrepareInstancesCopiesAdapterRecords(t *testing.T) {
	instances, limits := testComputePrepareInstances()
	want, _ := testComputePrepareInstances()
	prepared, err := copyComputePrepareInstances(instances, limits)
	if err != nil || !reflect.DeepEqual(prepared, want) {
		t.Fatalf("ordered adapter records did not round-trip: %v", err)
	}
	// The same literal nonce can belong to two different instances.
	instances[0].InstanceId = "z9"
	instances[0].E2ePublicKey[1] = 3
	instances[0].Nonces[0] = "edit"
	instances[0].LoadHint = 7
	instances[1] = nil
	if !reflect.DeepEqual(prepared, want) {
		t.Fatal("adapter changes reached the prepared records")
	}
	prepared[0].E2ePublicKey[0] = 9
	prepared[0].Nonces[1] = "lost"
	if instances[0].E2ePublicKey[0] != 0 || instances[0].Nonces[1] != "next" {
		t.Fatal("prepare changes reached the adapter's records")
	}
}

func TestComputePrepareInstancesRefusesMalformedRecords(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func([]*ComputeInstanceKey)
		want   string
	}{
		{"nil instance", func(rows []*ComputeInstanceKey) { rows[1] = nil }, "TEE prepare returned an invalid instance id"},
		{"empty id", func(rows []*ComputeInstanceKey) { rows[1].InstanceId = "" }, "TEE prepare returned an invalid instance id"},
		{"padded id", func(rows []*ComputeInstanceKey) { rows[1].InstanceId = " a" }, "TEE prepare returned an invalid instance id"},
		{"invalid UTF-8 id", func(rows []*ComputeInstanceKey) { rows[1].InstanceId = "\xff" }, "TEE prepare returned an invalid instance id"},
		{"duplicate id", func(rows []*ComputeInstanceKey) { rows[1].InstanceId = "b2" }, "TEE prepare repeated an instance id"},
		{"empty key", func(rows []*ComputeInstanceKey) { rows[1].E2ePublicKey = nil }, "TEE prepare returned an invalid public key size"},
		{"missing nonces", func(rows []*ComputeInstanceKey) { rows[1].Nonces = nil }, "TEE prepare returned an invalid nonce count"},
		{"empty nonce", func(rows []*ComputeInstanceKey) { rows[1].Nonces[0] = "" }, "TEE prepare returned an invalid instance nonce"},
		{"padded nonce", func(rows []*ComputeInstanceKey) { rows[1].Nonces[0] = "abc " }, "TEE prepare returned an invalid instance nonce"},
		{"control in nonce", func(rows []*ComputeInstanceKey) { rows[1].Nonces[0] = "ab\nc" }, "TEE prepare returned an invalid instance nonce"},
		{"invalid UTF-8 nonce", func(rows []*ComputeInstanceKey) { rows[1].Nonces[0] = "a\xff" }, "TEE prepare returned an invalid instance nonce"},
		{"duplicate instance nonce", func(rows []*ComputeInstanceKey) { rows[1].Nonces = []string{"same", "same"} }, "TEE prepare repeated a nonce for one instance"},
		{"negative load", func(rows []*ComputeInstanceKey) { rows[1].LoadHint = -0.5 }, "TEE prepare returned an invalid load hint"},
		{"NaN load", func(rows []*ComputeInstanceKey) { rows[1].LoadHint = math.NaN() }, "TEE prepare returned an invalid load hint"},
		{"infinite load", func(rows []*ComputeInstanceKey) { rows[1].LoadHint = math.Inf(1) }, "TEE prepare returned an invalid load hint"},
	} {
		instances, limits := testComputePrepareInstances()
		test.change(instances)
		prepared, err := copyComputePrepareInstances(instances, limits)
		if prepared != nil || err == nil || err.Error() != test.want {
			t.Errorf("%s: want a refusal and no records: %v", test.name, err)
		}
	}
}

func TestComputePrepareInstancesUsesCallerBounds(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*computePrepareInstanceLimits)
		want   string
	}{
		{"missing instance limit", func(limits *computePrepareInstanceLimits) { limits.InstanceMaxCount = 0 }, "TEE prepare instance limits must be positive"},
		{"missing id limit", func(limits *computePrepareInstanceLimits) { limits.InstanceIdMaxByteCount = 0 }, "TEE prepare instance limits must be positive"},
		{"missing key limit", func(limits *computePrepareInstanceLimits) { limits.E2ePublicKeyMaxByteCount = 0 }, "TEE prepare instance limits must be positive"},
		{"missing nonce count limit", func(limits *computePrepareInstanceLimits) { limits.NonceMaxCount = 0 }, "TEE prepare instance limits must be positive"},
		{"missing nonce byte limit", func(limits *computePrepareInstanceLimits) { limits.NonceMaxByteCount = 0 }, "TEE prepare instance limits must be positive"},
		{"negative total limit", func(limits *computePrepareInstanceLimits) { limits.ValueMaxByteCount = -1 }, "TEE prepare instance limits must be positive"},
		{"instance count", func(limits *computePrepareInstanceLimits) { limits.InstanceMaxCount = 1 }, "TEE prepare returned too many instances"},
		{"instance id size", func(limits *computePrepareInstanceLimits) { limits.InstanceIdMaxByteCount = 1 }, "TEE prepare returned an invalid instance id"},
		{"key size", func(limits *computePrepareInstanceLimits) { limits.E2ePublicKeyMaxByteCount = 2 }, "TEE prepare returned an invalid public key size"},
		{"nonce count", func(limits *computePrepareInstanceLimits) { limits.NonceMaxCount = 1 }, "TEE prepare returned an invalid nonce count"},
		{"nonce size", func(limits *computePrepareInstanceLimits) { limits.NonceMaxByteCount = 3 }, "TEE prepare returned an invalid instance nonce"},
		{"total size", func(limits *computePrepareInstanceLimits) { limits.ValueMaxByteCount = 20 }, "TEE prepare exceeded the value byte limit"},
	} {
		instances, limits := testComputePrepareInstances()
		test.change(&limits)
		prepared, err := copyComputePrepareInstances(instances, limits)
		if prepared != nil || err == nil || err.Error() != test.want {
			t.Errorf("%s: want a refusal and no records: %v", test.name, err)
		}
	}
	_, limits := testComputePrepareInstances()
	for _, empty := range [][]*ComputeInstanceKey{nil, {}} {
		prepared, err := copyComputePrepareInstances(empty, limits)
		if err != nil || !reflect.DeepEqual(prepared, empty) {
			t.Fatalf("empty adapter result did not round-trip: %v", err)
		}
	}
}

func TestComputePrepareInstancesChecksAllocationBounds(t *testing.T) {
	_, limits := testComputePrepareInstances()
	limits.ValueMaxByteCount = 5
	prepared, err := copyComputePrepareInstances([]*ComputeInstanceKey{nil, nil}, limits)
	if prepared != nil || err == nil || err.Error() != "TEE prepare exceeded the value byte limit" {
		t.Fatalf("instance count must fit the byte budget before reading records: %v", err)
	}

	limits.ValueMaxByteCount = 6
	prepared, err = copyComputePrepareInstances([]*ComputeInstanceKey{{
		InstanceId:   "b2",
		E2ePublicKey: []byte{0, 255, 7},
		Nonces:       []string{"", ""},
	}}, limits)
	if prepared != nil || err == nil || err.Error() != "TEE prepare exceeded the value byte limit" {
		t.Fatalf("nonce count must fit the remaining byte budget before reading nonces: %v", err)
	}

	limits.ValueMaxByteCount = 3
	instances := []*ComputeInstanceKey{{
		InstanceId:   "i",
		E2ePublicKey: []byte{1},
		Nonces:       []string{"n"},
	}}
	prepared, err = copyComputePrepareInstances(instances, limits)
	if err != nil || !reflect.DeepEqual(prepared, instances) {
		t.Fatalf("a minimum record must fit its exact byte budget: %v", err)
	}
}
