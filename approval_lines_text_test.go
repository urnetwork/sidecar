//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strconv"
	"testing"
)

// One line as a test reads it: its id or name, its marks and its values by kind.
func testApprovalLineText(line *ApprovalLine) string {
	text := line.Id
	if text == "" {
		text = "(" + line.Name + ")"
	}
	if line.Entry != 0 {
		text += " " + strconv.Itoa(line.Entry)
	}
	if line.Outside {
		text += " outside"
	}
	if line.Support {
		text += " support"
	}
	for _, value := range line.Values {
		text += " | " + value.Kind + " "
		switch value.Kind {
		case ApprovalValueWord:
			text += value.Id
		case ApprovalValueCount, ApprovalValueTime, ApprovalValueAmount, ApprovalValueSize:
			text += strconv.FormatInt(value.Number, 10) + value.Text
		default:
			text += value.Text
		}
	}
	return text
}

// The lines of a compute render of stored by its request's own fields, with nothing the page adds of the request itself.
func testApprovalLinesOfCompute(t *testing.T, stored *StoredCanonicalAction) []string {
	t.Helper()
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
	lines := []string{}
	for _, line := range render.Lines {
		lines = append(lines, testApprovalLineText(line))
	}
	return lines
}
