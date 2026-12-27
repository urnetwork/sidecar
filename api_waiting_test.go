package sidecar

// GET /sidecar/waiting on every leg, as api_limits_test.go holds GET /sidecar/limits.

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The route's body is read as it is, with a name left out empty, and a body that is not the route's is refused.
func TestSidecarApiWaitingReadsItsBody(t *testing.T) {
	phoneId, tabletId := NewId(), NewId()
	setUp := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	phone := `{"sidecar_id":"` + phoneId.String() + `","device_name":"Pocket phone","create_time":"2026-03-04T05:06:07Z"}`
	tablet := `{"sidecar_id":"` + tabletId.String() + `","create_time":"2026-03-04T05:06:07Z"}`
	transport := answerWith(http.StatusOK, `{"devices":[`+phone+`,`+tablet+`]}`)
	devices, err := newTestSidecarApi(t, transport).Waiting(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 || *devices[0] != (SidecarWaitingDevice{SidecarId: phoneId, DeviceName: "Pocket phone", CreateTime: setUp}) ||
		*devices[1] != (SidecarWaitingDevice{SidecarId: tabletId, CreateTime: setUp}) {
		t.Errorf("the devices: %+v", devices)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != "GET" || request.URL.String() != validSidecarSettings().ApiUrl+"/sidecar/waiting" || len(body) != 0 ||
		request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("request %s %s with %d bytes and %d authorizations", request.Method, request.URL, len(body), len(request.Header.Values("Authorization")))
	}

	if devices, err := newTestSidecarApi(t, answerWith(http.StatusOK, `{"devices":[]}`)).Waiting(t.Context()); err != nil || len(devices) != 0 {
		t.Errorf("none waits: %+v %v", devices, err)
	}
	for name, body := range map[string]string{
		"no list":          `{}`,
		"a null":           `{"devices":[null]}`,
		"no id":            `{"devices":[{"device_name":"Pocket phone","create_time":"2026-03-04T05:06:07Z"}]}`,
		"the same twice":   `{"devices":[` + phone + `,` + phone + `]}`,
		"too many":         `{"devices":[` + strings.Repeat(tablet+",", sidecarWaitingMaxCount) + phone + `]}`,
		"an endless name":  `{"devices":[{"sidecar_id":"` + phoneId.String() + `","device_name":"` + strings.Repeat("a", sidecarWaitingMaxNameByteCount+1) + `","create_time":"2026-03-04T05:06:07Z"}]}`,
		"a time of no use": `{"devices":[{"sidecar_id":"` + phoneId.String() + `","create_time":"yesterday"}]}`,
	} {
		if devices, err := newTestSidecarApi(t, answerWith(http.StatusOK, body)).Waiting(t.Context()); err == nil {
			t.Errorf("%s: %+v", name, devices)
		}
	}
	// a refusal keeps its status, so a caller tells a server that has no such route
	var refusal *SidecarApiError
	if _, err := newTestSidecarApi(t, answerWith(http.StatusNotFound, `not found`)).Waiting(t.Context()); !errors.As(err, &refusal) || refusal.Status != http.StatusNotFound {
		t.Errorf("no such route: %v", err)
	}
}

// The refusal names the device alone, and a code in the 200's error object comes back as it is.
func TestSidecarApiRefusesAWaitingDevice(t *testing.T) {
	phoneId := NewId()
	transport := answerWith(http.StatusOK, `{}`)
	if err := newTestSidecarApi(t, transport).RefuseWaiting(t.Context(), phoneId); err != nil {
		t.Fatal(err)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != "POST" || request.URL.String() != validSidecarSettings().ApiUrl+"/sidecar/waiting-refuse" ||
		string(body) != `{"sidecar_id":"`+phoneId.String()+`"}` || request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("request %s %s: %s", request.Method, request.URL, body)
	}
	for _, code := range []string{SidecarRefuseSettled, SidecarRefuseGone, SidecarRefuseForbidden} {
		var refusal *SidecarApiError
		err := newTestSidecarApi(t, answerWith(http.StatusOK, `{"error":{"message":"No.","code":"`+code+`"}}`)).RefuseWaiting(t.Context(), phoneId)
		if !errors.As(err, &refusal) || refusal.Code != code {
			t.Errorf("%s: %v", code, err)
		}
	}
	if err := newTestSidecarApi(t, answerWith(http.StatusOK, `{}`)).RefuseWaiting(t.Context(), Id{}); !errors.Is(err, ErrSidecarApiArgs) {
		t.Errorf("no device: %v", err)
	}
}
