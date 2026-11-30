package mcp

// Treatment is how the gateway handles a client→server method (PROXY D5).
type Treatment uint8

// Treatments.
const (
	Deny           Treatment = iota // -32601, audited method_denied
	FullPipeline                    // tools/call: D8
	NonToolRead                     // resources/read, prompts/get: D8c
	Completion                      // completion/complete: D8c when the agent's policy allows it
	ListFiltered                    // tools/list, resources/list, templates, prompts/list: D10 / D8c
	Lifecycle                       // initialize, notifications/initialized, server/discover: capability stripping + instructions scan
	Subscription                    // subscriptions/listen: D12 streaming limits
	ResourceSub                     // resources/subscribe, unsubscribe: policy check on the URI
	LogLevel                        // logging/setLevel: only with allow_log_level
	Cancel                          // notifications/cancelled: D6 mapping
	ClientProgress                  // notifications/progress from the client (2025 era)
	Ping                            // answered by the broker (2025 era)
)

var stateless = map[string]Treatment{
	"server/discover":          Lifecycle,
	"tools/list":               ListFiltered,
	"tools/call":               FullPipeline,
	"resources/list":           ListFiltered,
	"resources/templates/list": ListFiltered,
	"resources/read":           NonToolRead,
	"prompts/list":             ListFiltered,
	"prompts/get":              NonToolRead,
	"completion/complete":      Completion,
	"subscriptions/listen":     Subscription,
	"notifications/cancelled":  Cancel,
}

var stateful = map[string]Treatment{
	"initialize":                Lifecycle,
	"notifications/initialized": Lifecycle,
	"tools/list":                ListFiltered,
	"tools/call":                FullPipeline,
	"resources/list":            ListFiltered,
	"resources/templates/list":  ListFiltered,
	"resources/read":            NonToolRead,
	"prompts/list":              ListFiltered,
	"prompts/get":               NonToolRead,
	"completion/complete":       Completion,
	"resources/subscribe":       ResourceSub,
	"resources/unsubscribe":     ResourceSub,
	"logging/setLevel":          LogLevel,
	"notifications/cancelled":   Cancel,
	"notifications/progress":    ClientProgress,
	"ping":                      Ping,
}

// TreatmentOf returns how a client method is handled in an era. Unknown methods are Deny; the policy's
// passthrough_methods escape hatch is applied by the gateway, not here.
func TreatmentOf(method string, isStateless bool) Treatment {
	table := stateful
	if isStateless {
		table = stateless
	}
	if t, ok := table[method]; ok {
		return t
	}
	return Deny
}

// SupportsMRTR reports whether a method may return resultType "input_required" (2026 era).
func SupportsMRTR(method string) bool {
	return method == "tools/call" || method == "resources/read" || method == "prompts/get"
}
