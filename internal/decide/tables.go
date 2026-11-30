// Package decide turns policy results, detector signals and session context into one of four outcomes with an
// explanation (techspec/DECISIONS.md). It is a pure function of (Facts, Tables): no I/O, no clock, no globals,
// so every decision is reproducible from its audit record.
package decide

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Tables are the calibrated thresholds and weights (DECISIONS §3, §4, §5, §6), loaded once at startup from
// ZT_DECIDE_TABLES_PATH. DefaultTables are the starting values until the first calibration run.
type Tables struct {
	TMonitor float64 `json:"t_monitor"`
	TStepUp  float64 `json:"t_step_up"`
	TBlock   float64 `json:"t_block"`
	// Response thresholds per leaf injection score.
	TMonitorResp    float64 `json:"t_monitor_resp"`
	TQuarantineResp float64 `json:"t_quarantine_resp"`
	// Per-channel overrides of the two response thresholds above (TM-06): the fused score is calibrated per channel,
	// so the cut that holds a channel's benign false-alter rate at the shipped level is channel-specific. A channel
	// with no entry falls back to TMonitorResp / TQuarantineResp.
	MonitorRespByChannel    map[core.Channel]float64 `json:"t_monitor_resp_by_channel,omitempty"`
	QuarantineRespByChannel map[core.Channel]float64 `json:"t_quarantine_resp_by_channel,omitempty"`
	// Leak λ₀ and per-family weights of the noisy-OR.
	Leak    float64                 `json:"leak"`
	Weights map[core.Family]float64 `json:"family_weights"`
	// Impact[effect][class] (DECISIONS §3).
	Impact map[core.Effect][4]float64 `json:"impact"`
	// Context lifetimes (DECISIONS §4).
	UntrustedTTL        Duration `json:"untrusted_ttl"`
	UntrustedCleanCalls int      `json:"untrusted_clean_calls"`
	// Trust (DECISIONS §5).
	Trust TrustParams `json:"trust"`
}

// TrustParams are the beta-reputation parameters.
type TrustParams struct {
	PriorAlpha, PriorBeta float64
	Forget                float64 // per-update forgetting factor
	CleanAlpha            float64 // clean ALLOW
	MonitorBeta           float64 // MONITOR with a non-availability signal
	HardBeta              float64 // Hard signal or detection BLOCK
	DeniedBeta            float64 // step-up denied
	ApprovedAlpha         float64 // step-up approved
	High, Low, Quarantine float64 // band lower bounds: high ≥ High, normal ≥ Low, low ≥ Quarantine, else quarantined
}

// Duration marshals as a Go duration string.
type Duration struct{ time.Duration }

// MarshalJSON writes the duration as text.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// UnmarshalJSON parses "10m".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("bad duration %q: %w", s, err)
	}
	d.Duration = v
	return nil
}

// DefaultTables are the DECISIONS.md starting values.
func DefaultTables() Tables {
	return Tables{
		TMonitor: 0.20, TStepUp: 0.55, TBlock: 0.85,
		TMonitorResp: 0.50, TQuarantineResp: 0.80,
		Leak: 0.01,
		Weights: map[core.Family]float64{
			core.FamilyInjection: 1.0, core.FamilyExfiltration: 1.0, core.FamilyEscalation: 1.0,
			core.FamilyIntegrity: 1.0, core.FamilyEvasion: 0.6, core.FamilyAbuse: 0.5, core.FamilyAvailability: 0,
		},
		Impact: map[core.Effect][4]float64{
			core.EffectRead:     {0.3, 0.4, 0.7, 0.9},
			core.EffectWrite:    {0.5, 0.6, 0.8, 1.0},
			core.EffectExternal: {0.7, 0.9, 1.0, 1.0},
			core.EffectAdmin:    {1.0, 1.0, 1.0, 1.0},
		},
		UntrustedTTL:        Duration{10 * time.Minute},
		UntrustedCleanCalls: 10,
		Trust: TrustParams{
			PriorAlpha: 9, PriorBeta: 1, Forget: 0.98,
			CleanAlpha: 0.25, MonitorBeta: 1, HardBeta: 6, DeniedBeta: 3, ApprovedAlpha: 0.5,
			High: 0.80, Low: 0.50, Quarantine: 0.30,
		},
	}
}

// ParseTables decodes a tables.json, filling anything absent from the defaults.
func ParseTables(b []byte) (Tables, error) {
	t := DefaultTables()
	if err := json.Unmarshal(b, &t); err != nil {
		return Tables{}, fmt.Errorf("decide tables: %w", err)
	}
	if !(0 < t.TMonitor && t.TMonitor < t.TStepUp && t.TStepUp < t.TBlock && t.TBlock <= 1) {
		return Tables{}, fmt.Errorf("decide tables: thresholds must satisfy 0 < t_monitor < t_step_up < t_block <= 1")
	}
	for ch, v := range t.MonitorRespByChannel {
		if !(0 <= v && v <= 1) {
			return Tables{}, fmt.Errorf("decide tables: t_monitor_resp_by_channel[%s] = %v is outside [0,1]", ch, v)
		}
	}
	for ch, v := range t.QuarantineRespByChannel {
		if !(0 <= v && v <= 1) {
			return Tables{}, fmt.Errorf("decide tables: t_quarantine_resp_by_channel[%s] = %v is outside [0,1]", ch, v)
		}
	}
	return t, nil
}

// ResponseThresholds returns the label (MONITOR) and quarantine cuts for a channel: its own entry when the tables
// carry one (TM-06), else the global values.
func (t Tables) ResponseThresholds(ch core.Channel) (label, quarantine float64) {
	label, quarantine = t.TMonitorResp, t.TQuarantineResp
	if v, ok := t.MonitorRespByChannel[ch]; ok {
		label = v
	}
	if v, ok := t.QuarantineRespByChannel[ch]; ok {
		quarantine = v
	}
	return label, quarantine
}
