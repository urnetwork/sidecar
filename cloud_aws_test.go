//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A session's credentials, valid for the suite's quarter hour.
func cloudAwsTestCredentials() *cloudAwsCredentials {
	return &cloudAwsCredentials{
		accessKeyId:     cloudAwsTestAccessKeyId,
		secretAccessKey: cloudAwsTestSecretAccessKey,
		sessionToken:    "synthetic-session-token",
		expiration:      cloudAwsTestSuiteTime.Add(15 * time.Minute),
	}
}

// Checks request is a Query call signed under cloudAwsTestCredentials for ec2 in us-east-2, recomputing the signature
// over the headers it names, and returns its form.
func cloudAwsTestVerifyQuery(t *testing.T, request *http.Request) url.Values {
	t.Helper()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	if request.Method != http.MethodPost || request.URL.Path != "/" ||
		request.Header.Get("X-Amz-Security-Token") != "synthetic-session-token" {
		t.Errorf("%s %s, token %q", request.Method, request.URL.Path, request.Header.Get("X-Amz-Security-Token"))
	}
	authorization := request.Header.Get("Authorization")
	resigned, err := http.NewRequest(request.Method, "https://"+request.Host+"/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resigned.Header.Set("Content-Type", request.Header.Get("Content-Type"))
	if err := cloudAwsSignHmac(resigned, body, cloudAwsTestCredentials(), "us-east-2", "ec2",
		cloudAwsTestSuiteTime); err != nil {
		t.Fatal(err)
	}
	if resigned.Header.Get("Authorization") != authorization || !strings.Contains(authorization,
		"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,") {
		t.Errorf("EC2 would refuse the signature %s", authorization)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	return form
}

// An EC2 GetConsoleOutput answer for instanceId carrying output.
func cloudAwsTestConsoleAnswer(instanceId string, output []byte) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<GetConsoleOutputResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
    <requestId>00000000-0000-4000-8000-000000000000</requestId>
    <instanceId>%s</instanceId>
    <timestamp>2015-08-30T12:35:00.000Z</timestamp>
    <output>%s</output>
</GetConsoleOutputResponse>`, instanceId, base64.StdEncoding.EncodeToString(output))
}

func TestCloudAwsConsoleOutputBounded(t *testing.T) {
	instanceId := "i-0123456789abcdef0"
	bootLine := []byte("ur-cloud-v1 boot sidecar_id=00112233445566778899aabbccddeeff safety=" +
		strings.Repeat("0123456789", 6) + "\n")
	var answer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		form := cloudAwsTestVerifyQuery(t, request)
		if form.Get("Action") != "GetConsoleOutput" || form.Get("Version") != "2016-11-15" ||
			form.Get("InstanceId") != instanceId || form.Get("Latest") != "true" || len(form) != 4 {
			t.Errorf("asked %v", form)
		}
		io.WriteString(writer, answer)
	}))
	defer server.Close()
	settings := cloudAwsTestServerSettings(server)
	read := func() ([]byte, error) {
		return cloudAwsConsoleOutput(context.Background(), server.Client(), settings, cloudAwsTestCredentials(),
			"us-east-2", instanceId, cloudAwsTestSuiteTime)
	}

	answer = cloudAwsTestConsoleAnswer(instanceId, bootLine)
	output, err := read()
	if err != nil || !bytes.Equal(output, bootLine) {
		t.Fatalf("output %q, %v", output, err)
	}
	// exactly the bound is kept whole
	full := bytes.Repeat([]byte("e"), int(settings.ConsoleOutputByteCount))
	answer = cloudAwsTestConsoleAnswer(instanceId, full)
	if output, err := read(); err != nil || !bytes.Equal(output, full) {
		t.Fatalf("a full console: %d bytes, %v", len(output), err)
	}
	for _, refused := range []struct {
		name   string
		answer string
	}{
		{name: "one byte past the bound", answer: cloudAwsTestConsoleAnswer(instanceId, append(full, 'x'))},
		{name: "another instance's", answer: cloudAwsTestConsoleAnswer("i-0fedcba9876543210", bootLine)},
		{name: "not base64", answer: strings.Replace(cloudAwsTestConsoleAnswer(instanceId, bootLine), "<output>",
			"<output>*", 1)},
		{name: "another answer", answer: `<DescribeInstancesResponse><instanceId>` + instanceId +
			`</instanceId></DescribeInstancesResponse>`},
		{name: "an answer past the response bound", answer: cloudAwsTestConsoleAnswer(instanceId, bootLine) +
			strings.Repeat(" ", int(settings.ResponseByteCount))},
	} {
		answer = refused.answer
		if output, err := read(); !errors.Is(err, errCloudAwsResponse) || output != nil {
			t.Errorf("%s: %d bytes, %v", refused.name, len(output), err)
		}
	}
}

func TestCloudAwsQueryRefusals(t *testing.T) {
	status := http.StatusForbidden
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(status)
		io.WriteString(writer, `<?xml version="1.0" encoding="UTF-8"?><Response><Errors><Error><Code>UnauthorizedOperation</Code>`+
			`<Message>You are not authorized to perform this operation.</Message></Error></Errors>`+
			`<RequestID>00000000-0000-4000-8000-000000000000</RequestID></Response>`)
	}))
	defer server.Close()
	settings := cloudAwsTestServerSettings(server)
	query := func(credentials *cloudAwsCredentials, instanceId string) error {
		_, err := cloudAwsConsoleOutput(context.Background(), server.Client(), settings, credentials, "us-east-2",
			instanceId, cloudAwsTestSuiteTime)
		return err
	}

	// the role removed in the console: access removed, with EC2's code and no message
	err := query(cloudAwsTestCredentials(), "i-0123456789abcdef0")
	statusError := &cloudAwsStatusError{}
	if !errors.Is(err, errCloudAwsAccessRemoved) || !errors.As(err, &statusError) ||
		statusError.code != "UnauthorizedOperation" || strings.Contains(err.Error(), "not authorized") {
		t.Errorf("a refused session: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := query(cloudAwsTestCredentials(), "i-0123456789abcdef0"); !errors.Is(err, errCloudAwsResponse) ||
		errors.Is(err, errCloudAwsAccessRemoved) {
		t.Errorf("an outage: %v", err)
	}

	// refused before anything is sent
	expired := cloudAwsTestCredentials()
	expired.expiration = cloudAwsTestSuiteTime
	if err := query(expired, "i-0123456789abcdef0"); !errors.Is(err, errCloudAwsSign) {
		t.Errorf("an expired session: %v", err)
	}
	for _, instanceId := range []string{"", "i-", "i-0123456789ABCDEF0", "vol-0123456789abcdef0", "i-01234567&Latest=false"} {
		if err := query(cloudAwsTestCredentials(), instanceId); !errors.Is(err, errCloudAwsSettings) {
			t.Errorf("instance %q: %v", instanceId, err)
		}
	}
	if _, err := cloudAwsQuery(context.Background(), server.Client(), settings, cloudAwsTestCredentials(), "iam",
		"us-east-2", "ListUsers", nil, cloudAwsTestSuiteTime); !errors.Is(err, errCloudAwsSettings) {
		t.Errorf("a service the adapter does not call: %v", err)
	}
}
