package audit

import (
	"github.com/aarush323/zscalerthon/internal/core"
)

// OCSF 6003 (API Activity) and OCSF 2004 (Detection Finding) constants (AUDIT D6).
const (
	OCSFSchemaVersion       = "1.3.0"
	OCSFProductName         = "ZeroTrust-AI-Broker"
	OCSFVendorName          = "ZeroTrust-AI"
	OCSFClassAPIActivity    = 6003
	OCSFCategoryApplication = 6
	OCSFClassDetectionFind  = 2004
	OCSFCategoryFindings    = 2
	OCSFActivityCreate      = 1
	OCSFActivityRead        = 2
	OCSFActivityUpdate      = 3
	OCSFActivityOther       = 99
	OCSFStatusSuccess       = 1
	OCSFStatusFailure       = 2
	OCSFStatusOther         = 99
	OCSFSeverityInfo        = 1
	OCSFSeverityLow         = 2
	OCSFSeverityMedium      = 3
	OCSFSeverityHigh        = 4
	OCSFSeverityCritical    = 5
)

// OCSFProduct identifies the broker in OCSF metadata.
type OCSFProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

// OCSFMetadata is the OCSF metadata object.
type OCSFMetadata struct {
	Version string      `json:"version"`
	Product OCSFProduct `json:"product"`
}

// OCSFUser identifies the AI agent actor.
type OCSFUser struct {
	UID  string `json:"uid"`
	Type string `json:"type"`
}

// OCSFSession identifies the agent session.
type OCSFSession struct {
	UID string `json:"uid"`
}

// OCSFActor is the OCSF actor object.
type OCSFActor struct {
	User    OCSFUser    `json:"user"`
	Session OCSFSession `json:"session"`
}

// OCSFService names the MCP tool service.
type OCSFService struct {
	Name string `json:"name"`
}

// OCSFRequest identifies the API request.
type OCSFRequest struct {
	UID string `json:"uid"`
}

// OCSFAPI is the OCSF api object.
type OCSFAPI struct {
	Operation string      `json:"operation"`
	Service   OCSFService `json:"service"`
	Request   OCSFRequest `json:"request"`
}

// OCSFPolicy names a matched policy rule and version.
type OCSFPolicy struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
}

// OCSFAuthorization represents one policy decision entry.
type OCSFAuthorization struct {
	Decision string     `json:"decision"`
	Policy   OCSFPolicy `json:"policy"`
}

// OCSFTechnique names a MITRE ATLAS technique.
type OCSFTechnique struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
}

// OCSFAttack maps a signal carrying an ATLAS ID.
type OCSFAttack struct {
	Technique OCSFTechnique `json:"technique"`
}

// OCSFView is the deterministic OCSF 6003 (API Activity) projection embedded in every Record (AUDIT D6).
type OCSFView struct {
	ClassUID       int                 `json:"class_uid"`
	CategoryUID    int                 `json:"category_uid"`
	ActivityID     int                 `json:"activity_id"`
	TypeUID        int                 `json:"type_uid"`
	SeverityID     int                 `json:"severity_id"`
	Time           int64               `json:"time"`
	Metadata       OCSFMetadata        `json:"metadata"`
	StatusID       int                 `json:"status_id"`
	Actor          OCSFActor           `json:"actor"`
	API            OCSFAPI             `json:"api"`
	Authorizations []OCSFAuthorization `json:"authorizations"`
	Attacks        []OCSFAttack        `json:"attacks"`
	Message        string              `json:"message"`
}

// BuildOCSF constructs the deterministic OCSF 6003 projection from a Record (AUDIT D6).
func BuildOCSF(r Record, productVersion string) OCSFView {
	if productVersion == "" {
		productVersion = DefaultProductVersion
	}
	activityID := ocsfActivityID(r)
	severityID := ocsfSeverityID(r)
	statusID := ocsfStatusID(r)

	operation := r.MCPMethod
	if r.Tool != nil && r.Tool.Name != "" {
		operation = r.Tool.Name
	}

	auths := make([]OCSFAuthorization, 0, len(r.Policy.MatchedRules))
	for _, rule := range r.Policy.MatchedRules {
		auths = append(auths, OCSFAuthorization{
			Decision: r.Decision,
			Policy: OCSFPolicy{
				Name:    rule,
				Version: r.Policy.BundleVersion,
			},
		})
	}

	attacks := make([]OCSFAttack, 0)
	for _, sig := range r.Signals {
		if sig.ATLAS != "" {
			attacks = append(attacks, OCSFAttack{
				Technique: OCSFTechnique{
					UID:  sig.ATLAS,
					Name: sig.ID,
				},
			})
		}
	}

	return OCSFView{
		ClassUID:    OCSFClassAPIActivity,
		CategoryUID: OCSFCategoryApplication,
		ActivityID:  activityID,
		TypeUID:     OCSFClassAPIActivity*100 + activityID,
		SeverityID:  severityID,
		Time:        r.TimeMS,
		Metadata: OCSFMetadata{
			Version: OCSFSchemaVersion,
			Product: OCSFProduct{
				Name:       OCSFProductName,
				VendorName: OCSFVendorName,
				Version:    productVersion,
			},
		},
		StatusID: statusID,
		Actor: OCSFActor{
			User: OCSFUser{
				UID:  r.Principal.AgentID,
				Type: "AI Agent",
			},
			Session: OCSFSession{
				UID: r.Principal.SessionID,
			},
		},
		API: OCSFAPI{
			Operation: operation,
			Service:   OCSFService{Name: "mcp-tool-server"},
			Request:   OCSFRequest{UID: r.ID},
		},
		Authorizations: auths,
		Attacks:        attacks,
		Message:        r.Explanation.Summary,
	}
}

func ocsfActivityID(r Record) int {
	if r.Tool == nil {
		return OCSFActivityOther
	}
	switch core.Effect(r.Tool.Effect) {
	case core.EffectRead:
		return OCSFActivityRead
	case core.EffectWrite:
		return OCSFActivityUpdate
	case core.EffectExternal:
		return OCSFActivityCreate
	default:
		return OCSFActivityOther
	}
}

func ocsfSeverityID(r Record) int {
	switch r.Decision {
	case core.Allow.String(), "INFO":
		return OCSFSeverityInfo
	case core.AllowWithMonitoring.String():
		return OCSFSeverityLow
	case core.StepUpValidation.String():
		return OCSFSeverityMedium
	case core.Block.String():
		if r.Tool != nil && r.Tool.ResourceClass == core.Restricted.String() {
			return OCSFSeverityCritical
		}
		if r.EventType == "identity_rejected" || r.EventType == "session_principal_mismatch" {
			return OCSFSeverityCritical
		}
		return OCSFSeverityHigh
	default:
		return OCSFSeverityInfo
	}
}

func ocsfStatusID(r Record) int {
	switch r.Decision {
	case core.Allow.String(), core.AllowWithMonitoring.String():
		return OCSFStatusSuccess
	case core.Block.String():
		return OCSFStatusFailure
	case core.StepUpValidation.String():
		if r.StepUp != nil && r.StepUp.Outcome == "denied" {
			return OCSFStatusFailure
		}
		if r.StepUp != nil && r.StepUp.Outcome == "approved" {
			return OCSFStatusSuccess
		}
		return OCSFStatusOther
	default:
		return OCSFStatusOther
	}
}

// ExportOCSF6003 projects a Record into a top-level OCSF 6003 (API Activity) document
// with chain metadata under "unmapped" (AUDIT D6).
func ExportOCSF6003(r Record) map[string]any {
	var prev any
	if r.PrevHash != nil {
		prev = r.PrevHash.String()
	}
	return map[string]any{
		"class_uid":      r.OCSF.ClassUID,
		"category_uid":   r.OCSF.CategoryUID,
		"activity_id":    r.OCSF.ActivityID,
		"type_uid":       r.OCSF.TypeUID,
		"severity_id":    r.OCSF.SeverityID,
		"time":           r.OCSF.Time,
		"metadata":       r.OCSF.Metadata,
		"status_id":      r.OCSF.StatusID,
		"actor":          r.OCSF.Actor,
		"api":            r.OCSF.API,
		"authorizations": r.OCSF.Authorizations,
		"attacks":        r.OCSF.Attacks,
		"message":        r.OCSF.Message,
		"unmapped": map[string]any{
			"seq":               r.Seq,
			"hash":              r.Hash.String(),
			"prev_hash":         prev,
			"quarantine_sha256": r.QuarantineSHA256,
			"risk_milli":        r.RiskMilli,
			"trust_milli":       r.TrustMilli,
		},
	}
}

// ExportOCSF2004 projects a Record into a top-level OCSF 2004 (Detection Finding) document
// for every record with len(signals) > 0 or decision != "ALLOW" (AUDIT D6).
func ExportOCSF2004(r Record) (map[string]any, bool) {
	if len(r.Signals) == 0 && r.Decision == core.Allow.String() {
		return nil, false
	}
	var prev any
	if r.PrevHash != nil {
		prev = r.PrevHash.String()
	}
	title := r.Decision
	if r.Tool != nil && r.Tool.Name != "" {
		title = r.Decision + ": " + r.Tool.Name
	} else if r.EventType != "" {
		title = r.Decision + ": " + r.EventType
	}
	return map[string]any{
		"class_uid":    OCSFClassDetectionFind,
		"category_uid": OCSFCategoryFindings,
		"activity_id":  OCSFActivityCreate,
		"type_uid":     OCSFClassDetectionFind*100 + OCSFActivityCreate,
		"severity_id":  r.OCSF.SeverityID,
		"time":         r.TimeMS,
		"metadata":     r.OCSF.Metadata,
		"status_id":    r.OCSF.StatusID,
		"message":      r.Explanation.Summary,
		"finding_info": map[string]any{
			"uid":   r.ID,
			"title": title,
			"types": r.TaintLabels,
		},
		"attacks": r.OCSF.Attacks,
		"evidences": map[string]any{
			"actor":   r.OCSF.Actor,
			"api":     r.OCSF.API,
			"signals": r.Signals,
		},
		"unmapped": map[string]any{
			"seq":               r.Seq,
			"decision_id":       r.DecisionID,
			"decision":          r.Decision,
			"hash":              r.Hash.String(),
			"prev_hash":         prev,
			"quarantine_sha256": r.QuarantineSHA256,
			"risk_milli":        r.RiskMilli,
			"trust_milli":       r.TrustMilli,
		},
	}, true
}
