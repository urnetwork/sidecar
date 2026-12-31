//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"reflect"
	"slices"
	"testing"
)

// A save's preview tells of every part of the compute block, each under its own name: a new field of the block is
// refused here until aclComputeBlockParts has it.
func TestAclSavePreviewTellsOfEachPartOfTheComputeBlock(t *testing.T) {
	block := reflect.TypeFor[AclComputeBlock]()
	told := []string{}
	for index := range block.NumField() {
		changed := &AclComputeBlock{}
		field := reflect.ValueOf(changed).Elem().Field(index)
		switch field.Kind() {
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		case reflect.Slice:
			field.Set(reflect.MakeSlice(field.Type(), 0, 0))
		case reflect.String:
			field.SetString("changed")
		default:
			field.SetInt(1)
		}
		keys := aclComputeBlockChanges(nil, changed)
		if len(keys) != 1 || slices.Contains(told, keys[0]) || !slices.Equal(aclComputeBlockChanges(changed, nil), keys) {
			t.Errorf("a change of %s alone is told as %q", block.Field(index).Name, keys)
			continue
		}
		told = append(told, keys[0])
		if same := aclComputeBlockChanges(changed, changed); len(same) != 0 {
			t.Errorf("no change of %s is told as %q", block.Field(index).Name, same)
		}
	}
}
