//go:build (ur_engine || darwin || (android && cgo && (arm64 || amd64))) && !ios_extension && !sidecar_http

// LiteRT-LM's C API through purego (DESIGN-COMPUTE §6.5, D-INFER-2): the backend the ur-engine helper drives, and the one
// the phones' and the macOS apps drive in their own process, over the library in their bundle (infer_engine_bundled.go).
// On Linux and Windows only the ur_engine build tag builds this file, which the helper's executable sets, so ur and the sdk
// link no binding and no LiteRT-LM symbol, and nothing here runs with the daemon's keys. The executable is cli built
// with that tag, whose cli/main_ur_engine.go calls InferEngineHelperMain (QD-1401). No cgo of ours: purego loads the C
// library and calls it, and one callback, made once, carries every stream's chunks by an integer key. On Android purego's
// own dlopen is a cgo file (check/settings_test.go's thirdPartyCgoFiles): the app's bind has cgo, and an Android build
// without it, as a test's is where there is no NDK, has no engine.
//
// What it holds to (§6.5):
//
//   - The helper checked every file against its pin before load is called (infer_engine_helper.go); load then opens
//     Dawn's library and the GPU plugins it pins first, by their checked paths, so the engine's own loads of them by
//     name find those, and the engine's C library last.
//   - The library must answer litert_lm_get_api_version with major version 1 and minor version 2 or later (C API
//     versioning: a library that does not export it is older than 1.0.0 and incompatible). Every symbol the binding uses
//     is resolved before the first call, so a library without one is refused whole at load, never at a later call.
//   - One conversation lives on one engine and an engine runs one call at a time (#2807): the helper's pool keeps it so.
//     A cancel calls litert_lm_conversation_cancel_process, the one call a stream allows from outside it, and the
//     conversation is then only deleted.
//   - No speculative decoding, so never multi-token prediction with clone (#4641, #5301).
//   - What the library does with copies of a conversation is told at inferEngineLiteRtOpening, which alone makes some.
//   - Nothing is written: the engine keeps no cache of the weights it packs, since its confinement gives it no place to
//     write one, and by default it would put one beside the model.
//   - The library logs nothing below a fatal fault: its log lines hold parts of the messages and tools it is given, and
//     the helper's stderr goes to the daemon's log. Every other fault comes back as a call's status or a chunk's error.
//
// The symbols and their signatures are those of LiteRT-LM v0.21.0's own headers, c/engine.h, c/conversation.h and
// c/error_reporter.h, C API 1.2.0: every function answers a LiteRtLmStatusCode, 0 for success, with its result in an out
// parameter; a stream's chunks are a message's JSON each, the final one empty but for an error or why the turn ended.
// The last error is kept a thread, so it is read on the thread whose call failed.

package sidecar

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unsafe"

	"github.com/ebitengine/purego"
)

// LiteRtLmStatusCode's success.
const inferEngineLiteRtStatusOk = 0

// The C API's version this binding speaks: the major one, and the least minor one, 1.2.0's litert_lm_stream_chunk_get_finish_reason
// being the newest function it calls.
const inferEngineLiteRtApiMajor, inferEngineLiteRtApiMinMinor = 1, 2

// kLiteRtLmLogSeverityFatal, kLiteRtLmConstraintProviderTypeLlGuidance, kLiteRtLmConstraintTypeJsonSchema and
// kLiteRtLmSamplerTypeTopP, the C API's enum values the binding passes.
const (
	inferEngineLiteRtLogFatal             = 5
	inferEngineLiteRtConstraintLlGuidance = 1
	inferEngineLiteRtConstraintJsonSchema = 2
	inferEngineLiteRtSamplerTopP          = 2
	inferEngineLiteRtCacheNone            = ":nocache"
	inferEngineLiteRtFinishContextWindow  = "max_tokens"
	inferEngineLiteRtSamplerTopK          = 64
	inferEngineLiteRtSamplerDefaultTopP   = 0.95
	inferEngineLiteRtSamplerDefaultHeat   = 1
)

// The C API's functions this binding calls. An out parameter for a string is a pointer into the library's memory, valid
// as long as what it was read from.
type inferEngineLiteRtApi struct {
	getApiVersion                 func(major *int32, minor *int32, patch *int32) int32
	setMinLogLevel                func(level int32) int32
	engineSettingsCreate          func(modelPath string, backend string, visionBackend uintptr, audioBackend uintptr, out *uintptr) int32
	engineSettingsSetMaxNumTokens func(settings uintptr, maxNumTokens int32) int32
	engineSettingsSetCacheDir     func(settings uintptr, cacheDir string) int32
	engineSettingsDelete          func(settings uintptr)
	engineCreate                  func(settings uintptr, out *uintptr) int32
	engineDelete                  func(engine uintptr)
	samplerParamsCreate           func(samplerType int32, out *uintptr) int32
	samplerParamsSetTopK          func(params uintptr, topK int32) int32
	samplerParamsSetTopP          func(params uintptr, topP float32) int32
	samplerParamsSetTemperature   func(params uintptr, temperature float32) int32
	samplerParamsDelete           func(params uintptr)
	sessionConfigCreate           func(out *uintptr) int32
	sessionConfigSetSamplerParams func(config uintptr, params uintptr) int32
	sessionConfigDelete           func(config uintptr)
	thinkingConfigCreate          func(out *uintptr) int32
	thinkingConfigSetEnable       func(config uintptr, enable bool) int32
	thinkingConfigDelete          func(config uintptr)
	conversationConfigCreate      func(out *uintptr) int32
	conversationConfigSetSession  func(config uintptr, sessionConfig uintptr) int32
	conversationConfigSetTemplate func(config uintptr, template string) int32
	conversationConfigSetSystem   func(config uintptr, contentJson string) int32
	conversationConfigSetMessages func(config uintptr, messagesJson string) int32
	conversationConfigSetTools    func(config uintptr, toolsJson string) int32
	conversationConfigSetDecoding func(config uintptr, enable bool) int32
	conversationConfigSetProvider func(config uintptr, provider int32) int32
	conversationConfigSetThinking func(config uintptr, thinkingConfig uintptr) int32
	conversationConfigDelete      func(config uintptr)
	conversationCreate            func(engine uintptr, config uintptr, out *uintptr) int32
	conversationDelete            func(conversation uintptr)
	conversationClone             func(conversation uintptr, out *uintptr) int32
	conversationRender            func(conversation uintptr, messageJson string, out **byte) int32
	conversationSendStream        func(conversation uintptr, messageJson string, extraContext uintptr, args uintptr, callback uintptr, callbackData uintptr) int32
	conversationCancel            func(conversation uintptr) int32
	conversationGetTokenCount     func(conversation uintptr, out *uintptr) int32
	optionalArgsCreate            func(out *uintptr) int32
	optionalArgsSetMaxOutput      func(args uintptr, maxOutputTokens int32) int32
	optionalArgsSetToolChoice     func(args uintptr, toolChoiceJson string) int32
	optionalArgsSetConstraint     func(args uintptr, constraintType int32, constraint string) int32
	optionalArgsSetPending        func(args uintptr, pending bool) int32
	optionalArgsDelete            func(args uintptr)
	chunkGetText                  func(chunk uintptr, out **byte) int32
	chunkIsFinal                  func(chunk uintptr, out *bool) int32
	chunkGetError                 func(chunk uintptr, out **byte) int32
	chunkGetFinishReason          func(chunk uintptr, out **byte) int32
	chunkGetExecutorStats         func(chunk uintptr, out **byte) int32
	lastErrorMessage              func() string
}

// A function's symbol and the field it fills.
type inferEngineLiteRtSymbolOf struct {
	name     string
	function any
}

// Each function's symbol, by the field it fills.
func (self *inferEngineLiteRtApi) symbols() []inferEngineLiteRtSymbolOf {
	return []inferEngineLiteRtSymbolOf{
		{name: "litert_lm_get_api_version", function: &self.getApiVersion},
		{name: "litert_lm_set_min_log_level", function: &self.setMinLogLevel},
		{name: "litert_lm_engine_settings_create", function: &self.engineSettingsCreate},
		{name: "litert_lm_engine_settings_set_max_num_tokens", function: &self.engineSettingsSetMaxNumTokens},
		{name: "litert_lm_engine_settings_set_cache_dir", function: &self.engineSettingsSetCacheDir},
		{name: "litert_lm_engine_settings_delete", function: &self.engineSettingsDelete},
		{name: "litert_lm_engine_create", function: &self.engineCreate},
		{name: "litert_lm_engine_delete", function: &self.engineDelete},
		{name: "litert_lm_sampler_params_create", function: &self.samplerParamsCreate},
		{name: "litert_lm_sampler_params_set_top_k", function: &self.samplerParamsSetTopK},
		{name: "litert_lm_sampler_params_set_top_p", function: &self.samplerParamsSetTopP},
		{name: "litert_lm_sampler_params_set_temperature", function: &self.samplerParamsSetTemperature},
		{name: "litert_lm_sampler_params_delete", function: &self.samplerParamsDelete},
		{name: "litert_lm_session_config_create", function: &self.sessionConfigCreate},
		{name: "litert_lm_session_config_set_sampler_params", function: &self.sessionConfigSetSamplerParams},
		{name: "litert_lm_session_config_delete", function: &self.sessionConfigDelete},
		{name: "litert_lm_thinking_config_create", function: &self.thinkingConfigCreate},
		{name: "litert_lm_thinking_config_set_enable_thinking", function: &self.thinkingConfigSetEnable},
		{name: "litert_lm_thinking_config_delete", function: &self.thinkingConfigDelete},
		{name: "litert_lm_conversation_config_create", function: &self.conversationConfigCreate},
		{name: "litert_lm_conversation_config_set_session_config", function: &self.conversationConfigSetSession},
		{name: "litert_lm_conversation_config_set_prompt_template", function: &self.conversationConfigSetTemplate},
		{name: "litert_lm_conversation_config_set_system_message", function: &self.conversationConfigSetSystem},
		{name: "litert_lm_conversation_config_set_messages", function: &self.conversationConfigSetMessages},
		{name: "litert_lm_conversation_config_set_tools", function: &self.conversationConfigSetTools},
		{name: "litert_lm_conversation_config_set_enable_constrained_decoding", function: &self.conversationConfigSetDecoding},
		{name: "litert_lm_conversation_config_set_constraint_provider", function: &self.conversationConfigSetProvider},
		{name: "litert_lm_conversation_config_set_thinking_config", function: &self.conversationConfigSetThinking},
		{name: "litert_lm_conversation_config_delete", function: &self.conversationConfigDelete},
		{name: "litert_lm_conversation_create", function: &self.conversationCreate},
		{name: "litert_lm_conversation_delete", function: &self.conversationDelete},
		{name: "litert_lm_conversation_clone", function: &self.conversationClone},
		{name: "litert_lm_conversation_render_message_to_string", function: &self.conversationRender},
		{name: "litert_lm_conversation_send_message_stream", function: &self.conversationSendStream},
		{name: "litert_lm_conversation_cancel_process", function: &self.conversationCancel},
		{name: "litert_lm_conversation_get_token_count", function: &self.conversationGetTokenCount},
		{name: "litert_lm_conversation_optional_args_create", function: &self.optionalArgsCreate},
		{name: "litert_lm_conversation_optional_args_set_max_output_tokens", function: &self.optionalArgsSetMaxOutput},
		{name: "litert_lm_conversation_optional_args_set_tool_choice", function: &self.optionalArgsSetToolChoice},
		{name: "litert_lm_conversation_optional_args_set_constraint", function: &self.optionalArgsSetConstraint},
		{name: "litert_lm_conversation_optional_args_set_has_pending_message", function: &self.optionalArgsSetPending},
		{name: "litert_lm_conversation_optional_args_delete", function: &self.optionalArgsDelete},
		{name: "litert_lm_stream_chunk_get_text", function: &self.chunkGetText},
		{name: "litert_lm_stream_chunk_is_final", function: &self.chunkIsFinal},
		{name: "litert_lm_stream_chunk_get_error", function: &self.chunkGetError},
		{name: "litert_lm_stream_chunk_get_finish_reason", function: &self.chunkGetFinishReason},
		{name: "litert_lm_stream_chunk_get_executor_stats_json", function: &self.chunkGetExecutorStats},
		{name: "litert_lm_get_last_error_message", function: &self.lastErrorMessage},
	}
}

// Runs call, the C API's function name, and answers its failure with the library's own text, which it keeps for the
// thread that called.
func (self *inferEngineLiteRtApi) do(name string, call func() int32) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if status := call(); status != inferEngineLiteRtStatusOk {
		return inferEngineFault(fmt.Sprintf("%s answered %d: %s", name, status, self.lastErrorMessage()))
	}
	return nil
}

// A C string's copy, empty for none.
func inferEngineLiteRtString(text *byte) string {
	if text == nil {
		return ""
	}
	length := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(text), length)) != 0 {
		length += 1
	}
	return string(unsafe.Slice(text, length))
}

// The backend: the C API, bound at the first load, and the one stream callback.
type inferEngineLiteRt struct {
	stateLock sync.Mutex
	api       *inferEngineLiteRtApi
	// the one callback every stream shares, made once, since purego never frees one
	callback uintptr
	// each stream in flight, by the key its callback_data carries
	streams   map[uintptr]*inferEngineLiteRtStream
	nextKey   uintptr
	libraries []uintptr
}

// The backend, with nothing loaded.
func newInferEngineLiteRt() *inferEngineLiteRt {
	return &inferEngineLiteRt{streams: map[uintptr]*inferEngineLiteRtStream{}}
}

// Binds the C API from the checked library at params' paths, once a helper.
func (self *inferEngineLiteRt) bind(params *inferEngineLoadParams) (*inferEngineLiteRtApi, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.api != nil {
		return self.api, nil
	}
	// Dawn and the plugins first, by their checked paths, so the engine's own loads by name find them
	preloads := []*inferEngineFile{}
	if params.Dawn != nil {
		preloads = append(preloads, params.Dawn)
	}
	preloads = append(preloads, params.GpuPlugins...)
	preloads = append(preloads, params.Libraries[1:]...)
	for _, file := range preloads {
		handle, err := inferEngineLiteRtOpen(file.Path)
		if err != nil {
			return nil, err
		}
		self.libraries = append(self.libraries, handle)
	}
	library, err := inferEngineLiteRtOpen(params.Libraries[0].Path)
	if err != nil {
		return nil, err
	}
	self.libraries = append(self.libraries, library)
	api := &inferEngineLiteRtApi{}
	for _, symbol := range api.symbols() {
		address, err := inferEngineLiteRtSymbol(library, symbol.name)
		if err != nil {
			return nil, fmt.Errorf("the engine library has no %s, which C API %d.%d exports", symbol.name, inferEngineLiteRtApiMajor, inferEngineLiteRtApiMinMinor)
		}
		purego.RegisterFunc(symbol.function, address)
	}
	major, minor, patch := int32(0), int32(0), int32(0)
	if status := api.getApiVersion(&major, &minor, &patch); status != inferEngineLiteRtStatusOk || major != inferEngineLiteRtApiMajor || minor < inferEngineLiteRtApiMinMinor {
		return nil, fmt.Errorf("the engine library's C API is %d.%d.%d, not %d.%d or a later %d", major, minor, patch, inferEngineLiteRtApiMajor, inferEngineLiteRtApiMinMinor, inferEngineLiteRtApiMajor)
	}
	if err := api.do("litert_lm_set_min_log_level", func() int32 { return api.setMinLogLevel(inferEngineLiteRtLogFatal) }); err != nil {
		return nil, err
	}
	self.callback = purego.NewCallback(self.chunk)
	self.api = api
	return api, nil
}

// See inferEngineBackend: one engine of the model a backend asks, each its own engine handle.
func (self *inferEngineLiteRt) load(params *inferEngineLoadParams) ([]inferEngineModel, error) {
	api, err := self.bind(params)
	if err != nil {
		return nil, err
	}
	models := []inferEngineModel{}
	for range params.Settings.InstanceCount {
		model, err := self.loadOne(api, params)
		if err != nil {
			for _, loaded := range models {
				loaded.close()
			}
			return nil, err
		}
		models = append(models, model)
	}
	return models, nil
}

// One engine over the model, for text alone: a manifest that lists images waits for a vision backend here.
func (self *inferEngineLiteRt) loadOne(api *inferEngineLiteRtApi, params *inferEngineLoadParams) (*inferEngineLiteRtModel, error) {
	settings := uintptr(0)
	if err := api.do("litert_lm_engine_settings_create", func() int32 {
		return api.engineSettingsCreate(params.Model.Path, params.Settings.Backend, 0, 0, &settings)
	}); err != nil {
		return nil, err
	}
	defer api.engineSettingsDelete(settings)
	if err := api.do("litert_lm_engine_settings_set_max_num_tokens", func() int32 {
		return api.engineSettingsSetMaxNumTokens(settings, int32(params.Settings.MaxTokenCount))
	}); err != nil {
		return nil, err
	}
	if err := api.do("litert_lm_engine_settings_set_cache_dir", func() int32 {
		return api.engineSettingsSetCacheDir(settings, inferEngineLiteRtCacheNone)
	}); err != nil {
		return nil, err
	}
	engine := uintptr(0)
	if err := api.do("litert_lm_engine_create", func() int32 { return api.engineCreate(settings, &engine) }); err != nil {
		return nil, err
	}
	return &inferEngineLiteRtModel{backend: self, api: api, engine: engine}, nil
}

// One stream in flight: its chunks go to chunk until its final one, then done closes, once.
type inferEngineLiteRtStream struct {
	chunk func(chunk *inferEngineChunk)
	done  chan struct{}
	once  sync.Once
	err   error
	// Closed at the first chunk that doesn't read, whose error unread is, the callback's alone until done closes. The
	// chunks after it are dropped, and the stream still ends with its final one.
	broken chan struct{}
	unread error
	// the tokens the engine decoded, by its own count at the final chunk
	outputTokenCount uint64
}

// The one callback: hands a chunk to the stream its callback_data names. It returns at once, as the C API asks, since
// its thread serves every stream of an engine.
func (self *inferEngineLiteRt) chunk(callbackData uintptr, chunk uintptr) uintptr {
	stream := func() *inferEngineLiteRtStream {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.streams[callbackData]
	}()
	if stream == nil || chunk == 0 {
		return 0
	}
	var failed error
	var text *byte
	if self.api.chunkGetError(chunk, &text); text != nil {
		failed = inferEngineFault(inferEngineLiteRtString(text))
	} else if self.api.chunkGetText(chunk, &text); text != nil && stream.unread == nil {
		received, err := inferEngineChunkOf(inferEngineLiteRtString(text))
		if err != nil {
			stream.unread = err
			close(stream.broken)
		} else {
			stream.chunk(received)
		}
	}
	final := false
	self.api.chunkIsFinal(chunk, &final)
	if final && failed == nil {
		failed = stream.unread
	}
	outputTokenCount := uint64(0)
	if final && failed == nil {
		if self.api.chunkGetExecutorStats(chunk, &text); text != nil {
			outputTokenCount = inferEngineOutputTokenCount(inferEngineLiteRtString(text))
		}
		if self.api.chunkGetFinishReason(chunk, &text); inferEngineLiteRtString(text) == inferEngineLiteRtFinishContextWindow {
			failed = newInferError(InferErrorContextLength, "the conversation filled the model's window")
		}
	}
	if final || failed != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.streams, callbackData)
		}()
		stream.once.Do(func() {
			stream.err = failed
			stream.outputTokenCount = outputTokenCount
			close(stream.done)
		})
	}
	return 0
}

// One engine.
type inferEngineLiteRtModel struct {
	backend *inferEngineLiteRt
	api     *inferEngineLiteRtApi
	engine  uintptr
}

// See inferEngineModel.
func (self *inferEngineLiteRtModel) open(config *inferEngineConversationConfig) (inferEngineConversation, error) {
	conversation, err := self.create(config)
	if err != nil {
		return nil, err
	}
	return conversation, nil
}

// A conversation of config's, which reads nothing until its first message.
func (self *inferEngineLiteRtModel) create(config *inferEngineConversationConfig) (*inferEngineLiteRtConversation, error) {
	api := self.api
	conversationConfig := uintptr(0)
	if err := api.do("litert_lm_conversation_config_create", func() int32 { return api.conversationConfigCreate(&conversationConfig) }); err != nil {
		return nil, err
	}
	defer api.conversationConfigDelete(conversationConfig)
	if err := self.setSampling(conversationConfig, config.Sampling); err != nil {
		return nil, err
	}
	thinkingConfig := uintptr(0)
	if err := api.do("litert_lm_thinking_config_create", func() int32 { return api.thinkingConfigCreate(&thinkingConfig) }); err != nil {
		return nil, err
	}
	defer api.thinkingConfigDelete(thinkingConfig)
	if err := api.do("litert_lm_thinking_config_set_enable_thinking", func() int32 {
		return api.thinkingConfigSetEnable(thinkingConfig, config.Thinking)
	}); err != nil {
		return nil, err
	}
	if err := api.do("litert_lm_conversation_config_set_thinking_config", func() int32 {
		return api.conversationConfigSetThinking(conversationConfig, thinkingConfig)
	}); err != nil {
		return nil, err
	}
	if config.Template != "" {
		if err := api.do("litert_lm_conversation_config_set_prompt_template", func() int32 {
			return api.conversationConfigSetTemplate(conversationConfig, config.Template)
		}); err != nil {
			return nil, err
		}
	}
	if config.System != "" {
		// the message's content alone
		system, err := json.Marshal([]*inferEngineContentPart{{Type: "text", Text: config.System}})
		if err != nil {
			return nil, err
		}
		if err := api.do("litert_lm_conversation_config_set_system_message", func() int32 {
			return api.conversationConfigSetSystem(conversationConfig, string(system))
		}); err != nil {
			return nil, err
		}
	}
	if config.History != nil {
		if err := api.do("litert_lm_conversation_config_set_messages", func() int32 {
			return api.conversationConfigSetMessages(conversationConfig, string(config.History))
		}); err != nil {
			return nil, err
		}
	}
	if config.Tools != nil {
		if err := api.do("litert_lm_conversation_config_set_tools", func() int32 {
			return api.conversationConfigSetTools(conversationConfig, string(config.Tools))
		}); err != nil {
			return nil, err
		}
	}
	switch config.Mode {
	case inferEngineModeTools:
		if err := api.do("litert_lm_conversation_config_set_enable_constrained_decoding", func() int32 {
			return api.conversationConfigSetDecoding(conversationConfig, true)
		}); err != nil {
			return nil, err
		}
	case inferEngineModeSchema:
		if err := api.do("litert_lm_conversation_config_set_constraint_provider", func() int32 {
			return api.conversationConfigSetProvider(conversationConfig, inferEngineLiteRtConstraintLlGuidance)
		}); err != nil {
			return nil, err
		}
	}
	conversation := uintptr(0)
	if err := api.do("litert_lm_conversation_create", func() int32 {
		return api.conversationCreate(self.engine, conversationConfig, &conversation)
	}); err != nil {
		return nil, err
	}
	return &inferEngineLiteRtConversation{model: self, conversation: conversation, schema: string(config.Schema)}, nil
}

// Gives conversationConfig the call's temperature and top-p, each the model's usual one where the call names the other
// alone; neither leaves the model's own sampling.
func (self *inferEngineLiteRtModel) setSampling(conversationConfig uintptr, sampling *InferSampling) error {
	if sampling == nil || (sampling.Temperature == nil && sampling.TopP == nil) {
		return nil
	}
	api := self.api
	temperature, topP := float32(inferEngineLiteRtSamplerDefaultHeat), float32(inferEngineLiteRtSamplerDefaultTopP)
	if sampling.Temperature != nil {
		temperature = float32(*sampling.Temperature)
	}
	if sampling.TopP != nil {
		topP = float32(*sampling.TopP)
	}
	params := uintptr(0)
	if err := api.do("litert_lm_sampler_params_create", func() int32 { return api.samplerParamsCreate(inferEngineLiteRtSamplerTopP, &params) }); err != nil {
		return err
	}
	defer api.samplerParamsDelete(params)
	if err := api.do("litert_lm_sampler_params_set_top_k", func() int32 { return api.samplerParamsSetTopK(params, inferEngineLiteRtSamplerTopK) }); err != nil {
		return err
	}
	if err := api.do("litert_lm_sampler_params_set_top_p", func() int32 { return api.samplerParamsSetTopP(params, topP) }); err != nil {
		return err
	}
	if err := api.do("litert_lm_sampler_params_set_temperature", func() int32 { return api.samplerParamsSetTemperature(params, temperature) }); err != nil {
		return err
	}
	sessionConfig := uintptr(0)
	if err := api.do("litert_lm_session_config_create", func() int32 { return api.sessionConfigCreate(&sessionConfig) }); err != nil {
		return err
	}
	defer api.sessionConfigDelete(sessionConfig)
	if err := api.do("litert_lm_session_config_set_sampler_params", func() int32 { return api.sessionConfigSetSamplerParams(sessionConfig, params) }); err != nil {
		return err
	}
	return api.do("litert_lm_conversation_config_set_session_config", func() int32 { return api.conversationConfigSetSession(conversationConfig, sessionConfig) })
}

// See inferEngineModel.
func (self *inferEngineLiteRtModel) close() {
	self.api.engineDelete(self.engine)
}

// One conversation.
type inferEngineLiteRtConversation struct {
	model        *inferEngineLiteRtModel
	conversation uintptr
	// schema mode: the JSON schema each answer follows
	schema string
	// a copy of an opening that was sent nothing yet, and about how many tokens it has that an earlier call read
	unsent            bool
	openingTokenCount uint64

	// held through each call of the library that a cancel could meet, since it takes one call on a handle at a time; never
	// while a stream is waited for
	stateLock sync.Mutex
	canceled  bool
	// a stream runs, which a cancel stops
	streaming bool
}

// The tokens the conversation holds, 0 where the engine doesn't say. A copy of an opening isn't asked before its first
// message (inferEngineLiteRtOpening).
func (self *inferEngineLiteRtConversation) tokenCount() uint64 {
	count := uintptr(0)
	if self.model.api.conversationGetTokenCount(self.conversation, &count) != inferEngineLiteRtStatusOk {
		return 0
	}
	return uint64(count)
}

// See inferEngineConversation. Its usage is the engine's own: what the conversation holds after the turn, less the tokens
// it decoded, is the input, and what it held before is the part it reused.
func (self *inferEngineLiteRtConversation) send(message json.RawMessage, args *inferEngineSendArgs, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
	api := self.model.api
	backend := self.model.backend
	optionalArgs := uintptr(0)
	if err := api.do("litert_lm_conversation_optional_args_create", func() int32 { return api.optionalArgsCreate(&optionalArgs) }); err != nil {
		return nil, err
	}
	defer api.optionalArgsDelete(optionalArgs)
	if 0 < args.MaxOutput {
		if err := api.do("litert_lm_conversation_optional_args_set_max_output_tokens", func() int32 {
			return api.optionalArgsSetMaxOutput(optionalArgs, int32(args.MaxOutput))
		}); err != nil {
			return nil, err
		}
	}
	if args.ToolChoice != "" {
		toolChoice, err := inferEngineToolChoiceJson(args.ToolChoice)
		if err != nil {
			return nil, err
		}
		if err := api.do("litert_lm_conversation_optional_args_set_tool_choice", func() int32 {
			return api.optionalArgsSetToolChoice(optionalArgs, string(toolChoice))
		}); err != nil {
			return nil, err
		}
	}
	if self.schema != "" {
		if err := api.do("litert_lm_conversation_optional_args_set_constraint", func() int32 {
			return api.optionalArgsSetConstraint(optionalArgs, inferEngineLiteRtConstraintJsonSchema, self.schema)
		}); err != nil {
			return nil, err
		}
	}
	if args.Open {
		if err := api.do("litert_lm_conversation_optional_args_set_has_pending_message", func() int32 {
			return api.optionalArgsSetPending(optionalArgs, true)
		}); err != nil {
			return nil, err
		}
	}
	heldTokenCount := self.openingTokenCount
	if !self.unsent {
		heldTokenCount = self.tokenCount()
	}
	self.unsent = false
	stream := &inferEngineLiteRtStream{chunk: chunk, done: make(chan struct{}), broken: make(chan struct{})}
	key := func() uintptr {
		backend.stateLock.Lock()
		defer backend.stateLock.Unlock()
		backend.nextKey += 1
		backend.streams[backend.nextKey] = stream
		return backend.nextKey
	}()
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.canceled {
			// told to stop before there was a stream to stop
			return errInferEngineCanceled
		}
		if err := api.do("litert_lm_conversation_send_message_stream", func() int32 {
			return api.conversationSendStream(self.conversation, string(message), 0, optionalArgs, backend.callback, key)
		}); err != nil {
			return err
		}
		self.streaming = true
		return nil
	}(); err != nil {
		func() {
			backend.stateLock.Lock()
			defer backend.stateLock.Unlock()
			delete(backend.streams, key)
		}()
		return nil, err
	}
	select {
	case <-stream.done:
	case <-stream.broken:
		// the caller deletes the conversation, so the stream ends first
		self.end(stream)
		<-stream.done
	}
	canceled := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// a cancel from here on touches nothing, so the token count below runs alone
		self.streaming = false
		return self.canceled
	}()
	if canceled {
		return nil, errInferEngineCanceled
	}
	if stream.err != nil {
		return nil, stream.err
	}
	usage := &InferUsage{OutputTokens: stream.outputTokenCount, CachedTokens: heldTokenCount}
	if tokenCount := self.tokenCount(); usage.OutputTokens < tokenCount {
		usage.InputTokens = tokenCount - usage.OutputTokens
	}
	usage.CachedTokens = min(usage.CachedTokens, usage.InputTokens)
	return usage, nil
}

// See inferEngineConversation: the stream ends with a final chunk, after which the conversation is only deleted. A send
// that has no stream yet sends nothing.
func (self *inferEngineLiteRtConversation) cancel() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.canceled = true
	if self.streaming {
		self.model.api.conversationCancel(self.conversation)
	}
}

// Stops a stream whose answer is of no use any more, unless it has ended.
func (self *inferEngineLiteRtConversation) end(stream *inferEngineLiteRtStream) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-stream.done:
	default:
		self.model.api.conversationCancel(self.conversation)
	}
}

// See inferEngineConversation.
func (self *inferEngineLiteRtConversation) close() {
	self.model.api.conversationDelete(self.conversation)
}

// The text the model would read were message sent now: for a conversation that was sent nothing, all of it from its start.
func (self *inferEngineLiteRtConversation) render(message json.RawMessage) (string, error) {
	var text *byte
	if err := self.model.api.do("litert_lm_conversation_render_message_to_string", func() int32 {
		return self.model.api.conversationRender(self.conversation, string(message), &text)
	}); err != nil {
		return "", err
	}
	return inferEngineLiteRtString(text), nil
}

// A copy of the conversation as it is, for a schema of its own.
func (self *inferEngineLiteRtConversation) clone(schema string) (*inferEngineLiteRtConversation, error) {
	conversation := uintptr(0)
	if err := self.model.api.do("litert_lm_conversation_clone", func() int32 {
		return self.model.api.conversationClone(self.conversation, &conversation)
	}); err != nil {
		return nil, err
	}
	return &inferEngineLiteRtConversation{model: self.model, conversation: conversation, schema: schema}, nil
}

// An opening in LiteRT-LM v0.21.0, whose C API reads no opening on its own: a conversation reads its system text and tools
// with its first message (#3948), and Gemma 4's template refuses to be read in parts (has_pending_message). What the
// library does is that the copies of one conversation share what any of them has read. A copy's text is compared with the
// tokens that are shared, and only what differs is read, on a context of the copy's own as soon as another copy is further
// along. So an opening is two conversations:
//
//	blank   was sent nothing, and never is. Every copy is made of it, so a copy has no message of anybody's before it, and
//	        the model reads the same text as in a conversation of its own
//	reader  a copy that was sent an empty message, for the opening to be read. It is there as long as the opening is: it is
//	        further along than a copy that starts, so none of them changes what it has read
//
// A context at its start has nothing to restore, so the library clears the shared one when it changes from another context
// to that of a copy that has read nothing (RestoreContext, its executor's). It changes to the reader's first, then, which
// asking for the reader's count of tokens does, and no call but the send may come between that and a copy's first message.
//
// All of that is for a model that keeps an entry for each token it has read (Gemma 4). One with a running state (Qwen3.5,
// Dory2.0) can't leave out what the reader read past the opening, its empty message's end and the token it answered: the
// library either answers with that still in its state or, patched, reads the opening again (LiteRT-LM #3165). Such a
// model's template renders a message in parts. Its reader is sent the message's start alone and stops there, right where a
// first message goes on, and every copy is made of the reader. A running state is a copy's own only in a library with the
// patch runtime-state-local-state of our fork.
type inferEngineLiteRtOpening struct {
	blank  *inferEngineLiteRtConversation
	reader *inferEngineLiteRtConversation
	// whether the reader stops where a first message goes on, and the copies are made of it
	parts bool
	// how the reader is sent its message
	args *inferEngineSendArgs
	// whether there was a copy: the first is made in the call that read the opening, which reused nothing
	copied bool
	// what the model reads before and after the text of a first message
	before string
	after  string
}

// What a chat template has that renders a message in parts, by which the library knows one too: it is told whether a part
// is the first and the last.
const inferEngineLiteRtPartsWord = "is_appending_to_prefill"

// A first message's text that no template changes, to see what is put around it.
const inferEngineLiteRtProbe = "QZPROBEZQ"

// A message of the person's with text.
func inferEngineLiteRtUserMessage(text string) (json.RawMessage, error) {
	return json.Marshal(&inferEngineMessage{Role: string(InferRoleUser), Content: []*inferEngineContentPart{{Type: "text", Text: text}}})
}

// See inferEngineModel.
func (self *inferEngineLiteRtModel) opening(config *inferEngineConversationConfig) (inferEngineOpening, error) {
	alone := *config
	alone.History, alone.Schema = nil, nil
	blank, err := self.create(&alone)
	if err != nil {
		return nil, err
	}
	// the library answers what it reads: one token, and with no tool, whose call would be cut short
	opening := &inferEngineLiteRtOpening{blank: blank, args: &inferEngineSendArgs{MaxOutput: 1}}
	if config.Mode == inferEngineModeTools {
		opening.args.ToolChoice = "none"
	}
	if strings.Contains(config.Template, inferEngineLiteRtPartsWord) {
		opening.parts, opening.args = true, &inferEngineSendArgs{Open: true}
	}
	if err := func() error {
		probe, err := inferEngineLiteRtUserMessage(inferEngineLiteRtProbe)
		if err != nil {
			return err
		}
		text, err := blank.render(probe)
		if err != nil {
			return err
		}
		var found bool
		if opening.before, opening.after, found = strings.Cut(text, inferEngineLiteRtProbe); !found {
			return errInferEngineOpeningUnfit
		}
		opening.reader, err = blank.clone("")
		return err
	}(); err != nil {
		opening.close()
		return nil, err
	}
	return opening, nil
}

// See inferEngineOpening. A copy takes no earlier turns, only a message, and an agent's first call has several of the
// person's side: its instructions, the note on its situation, the prompt. So the text of all the turns, as the engine itself
// renders them, is sent as one message's, the marks between the turns in it. It is held against what the model would read
// in a conversation of its own, to the byte. Text alone goes this way.
func (self *inferEngineLiteRtOpening) first(config *inferEngineConversationConfig, message json.RawMessage) (json.RawMessage, error) {
	last := &inferEngineMessage{}
	if err := json.Unmarshal(message, last); err != nil {
		return nil, err
	}
	// a space at the start of a text can be one token with the line that the opening stops at the end of
	joins := func(text string) bool {
		return self.parts && strings.TrimLeftFunc(text, unicode.IsSpace) != text
	}
	if config.History == nil {
		if 0 < len(last.Content) && joins(last.Content[0].Text) {
			return nil, errInferEngineOpeningUnfit
		}
		return message, nil
	}
	turns := []*inferEngineMessage{}
	if err := json.Unmarshal(config.History, &turns); err != nil {
		return nil, err
	}
	for _, turn := range append(turns, last) {
		if slices.ContainsFunc(turn.Content, func(part *inferEngineContentPart) bool { return part.Type == "image" }) {
			return nil, errInferEngineOpeningUnfit
		}
	}
	whole, err := func() (string, error) {
		// nothing is written in it, and what holds an answer to a tool's form takes a second to make
		rendered := *config
		rendered.Mode = inferEngineModePlain
		conversation, err := self.blank.model.create(&rendered)
		if err != nil {
			return "", err
		}
		defer conversation.close()
		return conversation.render(message)
	}()
	if err != nil {
		return nil, err
	}
	text, begins := strings.CutPrefix(whole, self.before)
	text, ends := strings.CutSuffix(text, self.after)
	if !begins || !ends || joins(text) {
		return nil, errInferEngineOpeningUnfit
	}
	first, err := inferEngineLiteRtUserMessage(text)
	if err != nil {
		return nil, err
	}
	if rendered, err := self.blank.render(first); err != nil {
		return nil, err
	} else if rendered != whole {
		return nil, errInferEngineOpeningUnfit
	}
	return first, nil
}

// See inferEngineOpening.
func (self *inferEngineLiteRtOpening) read() error {
	message, err := inferEngineLiteRtUserMessage("")
	if err != nil {
		return err
	}
	if _, err := self.reader.send(message, self.args, func(chunk *inferEngineChunk) {}); err != nil || !self.parts {
		return err
	}
	// the rest of a message is its text and what ends it, or the template doesn't render in parts as it says. A copy is
	// asked, since the library takes a message that it renders for the last part
	probe, err := inferEngineLiteRtUserMessage(inferEngineLiteRtProbe)
	if err != nil {
		return err
	}
	rest, err := self.reader.clone("")
	if err != nil {
		return err
	}
	defer rest.close()
	if text, err := rest.render(probe); err != nil {
		return err
	} else if text != inferEngineLiteRtProbe+self.after {
		return errInferEngineOpeningUnfit
	}
	return nil
}

// See inferEngineOpening.
func (self *inferEngineLiteRtOpening) cancel() {
	self.reader.cancel()
}

// See inferEngineOpening.
func (self *inferEngineLiteRtOpening) copy(config *inferEngineConversationConfig) (inferEngineConversation, error) {
	// changes to the reader's context
	tokenCount := self.reader.tokenCount()
	if tokenCount == 0 {
		return nil, newInferError(InferErrorEngineFailed, "the opening was not read")
	}
	source := self.blank
	if self.parts {
		source = self.reader
	}
	conversation, err := source.clone(string(config.Schema))
	if err != nil {
		return nil, err
	}
	conversation.unsent = true
	if self.copied {
		conversation.openingTokenCount = tokenCount
	}
	self.copied = true
	return conversation, nil
}

// See inferEngineOpening.
func (self *inferEngineLiteRtOpening) close() {
	if self.reader != nil {
		self.reader.close()
	}
	self.blank.close()
}
