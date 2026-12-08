//go:build !js && !ios && !android && !sdk_mobile_bind

// Carries a supplied Gemini design fixture through synthetic process ancestry.

package sidecartest

// SendFakeGeminiHook hands a supplied design payload to the sink under a synthetic Gemini process.
func SendFakeGeminiHook(table *FakeProcessTable, parentPid int, cwd string, sink FakeHookSink, payload []byte) error {
	harness := &FakeHarness{
		harness: "gemini", table: table, cwd: cwd, sink: sink, process: table.Spawn(parentPid, "gemini"),
	}
	defer harness.Exit()
	return harness.Hook(payload)
}
