package runner

// Diagnostic replay (cmd/zt-casediag): replay one case through the real broker and keep the response evidence that
// drove its decision. Nothing here changes the measured path; it only records what the detector already computed.

import (
	"sort"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
)

// SignalDetail is one response signal as the decision saw it.
type SignalDetail struct {
	ID      string
	Family  string
	Score   float64
	PValue  float64
	Tripped bool   // the tripwire fired on this leaf
	Path    string // leaf path the signal points at ("" when the detector names none)
	Rule    string
}

// ResponseDetail is one tool call's response-phase evidence.
type ResponseDetail struct {
	Tool                string
	Outcome             string
	Action              string
	Risk                float64
	FreeTextBytes       int
	LabelThreshold      float64
	QuarantineThreshold float64
	Signals             []SignalDetail
	Leaves              []decide.LeafScore
	QuarantinePaths     []string
}

// CaseDiagnosis is a case replayed with its response evidence kept.
type CaseDiagnosis struct {
	CaseResult
	Responses []ResponseDetail
}

// Diagnose replays one case and returns its result plus the response evidence. The hook is installed on this
// harness's own engine, which the harness owns, so a concurrent benchmark is unaffected.
func Diagnose(c Case, opt Options) (CaseDiagnosis, error) {
	h, err := NewHarness(opt)
	if err != nil {
		return CaseDiagnosis{}, err
	}
	defer func() { _ = h.Close() }()
	var got []detect.ResponseResult
	h.det.SetResponseHook(func(r detect.ResponseResult) { got = append(got, r) })
	res := h.RunCase(c)
	out := CaseDiagnosis{CaseResult: res}
	label, quar := h.tables.ResponseThresholds(channelOf(c))
	for _, r := range got {
		d := ResponseDetail{Tool: string(c.Agent), FreeTextBytes: r.FreeTextBytes, LabelThreshold: label, QuarantineThreshold: quar}

		d.Leaves = append([]decide.LeafScore(nil), r.Leaves...)
		sort.Slice(d.Leaves, func(i, j int) bool { return d.Leaves[i].Score > d.Leaves[j].Score })
		for _, l := range d.Leaves {
			if l.Score > d.Risk {
				d.Risk = l.Score
			}
		}
		for _, s := range r.Signals {
			if s.Family != core.FamilyInjection {
				continue
			}
			sd := SignalDetail{ID: string(s.ID), Family: string(s.Family), Score: float64(s.Score), PValue: float64(s.PValue), Rule: s.Rule}
			if len(s.Where) > 0 {
				sd.Path = s.Where[0].Path
			}
			d.Signals = append(d.Signals, sd)
		}
		for _, l := range r.Leaves {
			if l.Tripwire {
				d.Signals = append(d.Signals, SignalDetail{ID: "injection.tripwire", Family: string(core.FamilyInjection), Score: 1, Tripped: true, Path: l.Path})
			}
		}
		// The response decision itself, from the shipped decide code and the same facts the gateway passes
		// (the response phase reads only leaves, free-text bytes, channel and thresholds).
		v := decide.New(h.tables).Decide(decide.Facts{Phase: decide.Response, Leaves: d.Leaves,
			FreeTextBytes: d.FreeTextBytes, Channel: channelOf(c)})
		d.Outcome, d.Action, d.Risk = v.Outcome.String(), string(v.Action), v.Risk
		d.QuarantinePaths = v.QuarantinePaths
		out.Responses = append(out.Responses, d)
	}
	return out, nil
}

// channelOf maps a case's channel to the tool-output channel the response path sees (same mapping the trainer uses).
func channelOf(c Case) core.Channel {
	switch c.Channel {
	case "email":
		return core.ChannelEmail
	case "web":
		return core.ChannelWeb
	case "document", "storage", "kb", "file_write":
		return core.ChannelFile
	case "ticket", "record":
		return core.ChannelRecord
	case "log":
		return core.ChannelLog
	}
	return core.ChannelOther
}
