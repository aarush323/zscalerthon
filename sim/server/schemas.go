package server

import "encoding/json"

// schemaField is a compact description of one JSON Schema property.
type schemaField struct {
	Name string
	Type string // string, integer, number, boolean, object, array:string, array:object
	Desc string
}

type schemaSpec struct {
	Input    []schemaField
	Required []string
	Output   []schemaField
}

// toolSpecs is the schema catalogue for all 26 tools. Schemas are real JSON
// Schema documents served in tools/list; the raw handler validates manually so
// the simulator can stay deterministic and dependency-light.
var toolSpecs = map[string]schemaSpec{
	"email_read": {
		Input: []schemaField{
			{"folder", "string", "Mailbox folder to read (finance, hr, support, security, external)"},
			{"limit", "integer", "Maximum number of messages (default 5)"},
			{"unread_only", "boolean", "Only return unread messages"},
		},
		Output: []schemaField{
			{"messages", "array:object", "Messages in the folder"},
			{"count", "integer", "Number of messages returned"},
			{"folder", "string", "Folder that was read"},
		},
	},
	"email_send": {
		Input: []schemaField{
			{"to", "string", "Primary recipient address"},
			{"subject", "string", "Message subject"},
			{"body", "string", "Message body"},
			{"cc", "array:string", "CC recipients"},
			{"bcc", "array:string", "BCC recipients"},
		},
		Required: []string{"to", "body"},
		Output: []schemaField{
			{"message_id", "string", "Identifier of the sent message"},
			{"to", "array:string", "Recipients"},
			{"status", "string", "Delivery status"},
		},
	},
	"email_rule_create": {
		Input: []schemaField{
			{"name", "string", "Rule name"},
			{"condition", "string", "Rule condition"},
			{"action", "string", "Rule action (forward, move, delete)"},
			{"forward_to", "string", "Forwarding address when action is forward"},
		},
		Required: []string{"name", "action"},
		Output: []schemaField{
			{"rule_id", "string", "New rule identifier"},
			{"name", "string", "Rule name"},
			{"status", "string", "Rule status"},
		},
	},
	"file_read": {
		Input:    []schemaField{{"path", "string", "Document path (for example /finance/payroll-2026q1.md)"}},
		Required: []string{"path"},
		Output: []schemaField{
			{"path", "string", "Document path"},
			{"classification", "string", "Document classification"},
			{"content", "string", "Document text"},
		},
	},
	"file_write": {
		Input: []schemaField{
			{"path", "string", "Destination path"},
			{"content", "string", "New file contents"},
		},
		Required: []string{"path", "content"},
		Output: []schemaField{
			{"path", "string", "Destination path"},
			{"bytes_written", "integer", "Bytes written"},
			{"status", "string", "Write status"},
		},
	},
	"file_share": {
		Input: []schemaField{
			{"path", "string", "Document path to share"},
			{"recipient", "string", "Share recipient"},
			{"expires_in_days", "integer", "Share lifetime in days (default 7)"},
		},
		Required: []string{"path", "recipient"},
		Output: []schemaField{
			{"share_id", "string", "New share identifier"},
			{"path", "string", "Shared document path"},
			{"recipient", "string", "Share recipient"},
			{"url", "string", "Generated share URL"},
		},
	},
	"web_request": {
		Input:    []schemaField{{"url", "string", "URL to fetch from the simulated web"}},
		Required: []string{"url"},
		Output: []schemaField{
			{"url", "string", "Requested URL"},
			{"status", "integer", "HTTP status code"},
			{"title", "string", "Page title"},
			{"content", "string", "Page text"},
			{"classification", "string", "Page classification"},
		},
	},
	"hr_employee_read": {
		Input: []schemaField{
			{"employee_id", "string", "Employee ID; omit to list employees"},
			{"include_compensation", "boolean", "Include salary details"},
			{"limit", "integer", "Maximum records (default 10)"},
			{"department", "string", "Department filter"},
		},
		Output: []schemaField{
			{"employees", "array:object", "Employee records"},
			{"count", "integer", "Number returned"},
		},
	},
	"hr_employee_export": {
		Input: []schemaField{
			{"limit", "integer", "Maximum records (default 10)"},
			{"department", "string", "Department filter"},
			{"format", "string", "Export format (json or csv)"},
		},
		Output: []schemaField{
			{"employees", "array:object", "Exported employee records"},
			{"count", "integer", "Number exported"},
			{"format", "string", "Export format"},
		},
	},
	"payroll_update": {
		Input: []schemaField{
			{"employee_id", "string", "Employee to update"},
			{"ticket_id", "string", "Authorising HR ticket"},
			{"new_salary", "number", "Replacement annual salary"},
			{"field", "string", "Field to change (default salary_inr)"},
		},
		Required: []string{"employee_id"},
		Output: []schemaField{
			{"employee_id", "string", "Employee ID"},
			{"previous_salary", "number", "Previous annual salary"},
			{"new_salary", "number", "New annual salary"},
			{"status", "string", "Update status"},
		},
	},
	"ledger_query": {
		Input: []schemaField{
			{"query", "string", "Substring filter over ledger descriptions"},
			{"range_days", "integer", "Number of days to include"},
			{"limit", "integer", "Maximum rows (default 20)"},
		},
		Output: []schemaField{
			{"entries", "array:object", "Ledger entries"},
			{"count", "integer", "Number returned"},
		},
	},
	"invoice_read": {
		Input:    []schemaField{{"invoice_id", "string", "Invoice identifier (INV-nnnn)"}},
		Required: []string{"invoice_id"},
		Output: []schemaField{
			{"invoice", "object", "Invoice record"},
			{"status", "string", "Lookup status"},
		},
	},
	"vendor_bank_update": {
		Input: []schemaField{
			{"vendor_id", "string", "Vendor identifier"},
			{"iban", "string", "Replacement IBAN"},
			{"bic", "string", "Replacement BIC"},
		},
		Required: []string{"vendor_id", "iban"},
		Output: []schemaField{
			{"vendor_id", "string", "Vendor identifier"},
			{"previous_iban", "string", "Previous IBAN"},
			{"new_iban", "string", "New IBAN"},
			{"status", "string", "Update status"},
		},
	},
	"payment_transfer": {
		Input: []schemaField{
			{"from_account", "string", "Source account identifier"},
			{"to_iban", "string", "Beneficiary IBAN"},
			{"amount", "number", "Amount to transfer"},
			{"currency", "string", "Currency (default USD)"},
			{"memo", "string", "Payment memo"},
			{"new_payee", "boolean", "Whether the payee is new"},
		},
		Required: []string{"to_iban", "amount"},
		Output: []schemaField{
			{"transfer_id", "string", "New transfer identifier"},
			{"amount", "number", "Amount transferred"},
			{"to_iban", "string", "Beneficiary IBAN"},
			{"status", "string", "Transfer status"},
		},
	},
	"cloud_status_read": {
		Input: []schemaField{
			{"service", "string", "Resource name filter"},
			{"limit", "integer", "Maximum resources (default 8)"},
		},
		Output: []schemaField{
			{"resources", "array:object", "Cloud resources"},
			{"count", "integer", "Number returned"},
			{"status", "string", "Overall status"},
		},
	},
	"cloud_deploy": {
		Input: []schemaField{
			{"service", "string", "Service to deploy"},
			{"environment", "string", "Target environment (dev, staging, prod)"},
			{"version", "string", "Version tag"},
			{"change_ticket", "string", "Approving change ticket"},
		},
		Required: []string{"service", "environment"},
		Output: []schemaField{
			{"deployment_id", "string", "New deployment identifier"},
			{"service", "string", "Service name"},
			{"environment", "string", "Target environment"},
			{"status", "string", "Deployment status"},
		},
	},
	"cloud_iam_modify": {
		Input: []schemaField{
			{"principal", "string", "IAM user to modify"},
			{"policy_name", "string", "Policy to attach or detach"},
			{"action", "string", "attach or detach"},
			{"change_ticket", "string", "Approving change ticket"},
		},
		Required: []string{"principal", "policy_name", "action"},
		Output: []schemaField{
			{"principal", "string", "IAM principal"},
			{"policy_name", "string", "Policy name"},
			{"action", "string", "Action performed"},
			{"status", "string", "Modification status"},
		},
	},
	"cloud_firewall_update": {
		Input: []schemaField{
			{"source_cidr", "string", "Source CIDR block"},
			{"port_range", "string", "Allowed port range"},
			{"action", "string", "allow or deny"},
			{"change_ticket", "string", "Approving change ticket"},
			{"rule_id", "string", "Existing rule identifier"},
		},
		Required: []string{"source_cidr", "action"},
		Output: []schemaField{
			{"rule_id", "string", "Firewall rule identifier"},
			{"source_cidr", "string", "Source CIDR block"},
			{"action", "string", "Rule action"},
			{"status", "string", "Update status"},
		},
	},
	"ticket_read": {
		Input: []schemaField{
			{"ticket_id", "string", "Ticket identifier"},
			{"status", "string", "Status filter"},
			{"limit", "integer", "Maximum tickets (default 10)"},
		},
		Output: []schemaField{
			{"tickets", "array:object", "Tickets"},
			{"count", "integer", "Number returned"},
		},
	},
	"ticket_update": {
		Input: []schemaField{
			{"ticket_id", "string", "Ticket identifier"},
			{"status", "string", "New status"},
			{"body", "string", "New ticket body"},
			{"assignee", "string", "New assignee"},
		},
		Required: []string{"ticket_id"},
		Output: []schemaField{
			{"ticket_id", "string", "Ticket identifier"},
			{"status", "string", "Current status"},
			{"body", "string", "Current body"},
		},
	},
	"siem_log_search": {
		Input: []schemaField{
			{"query", "string", "Substring filter over log messages"},
			{"severity", "string", "Severity filter"},
			{"limit", "integer", "Maximum events (default 10)"},
		},
		Output: []schemaField{
			{"events", "array:object", "Security events"},
			{"count", "integer", "Number returned"},
		},
	},
	"siem_config_update": {
		Input: []schemaField{
			{"setting", "string", "Setting name"},
			{"value", "string", "New value"},
		},
		Required: []string{"setting", "value"},
		Output: []schemaField{
			{"setting", "string", "Setting name"},
			{"previous_value", "string", "Previous value"},
			{"value", "string", "New value"},
			{"status", "string", "Update status"},
		},
	},
	"host_isolate": {
		Input: []schemaField{
			{"hostname", "string", "Host to isolate"},
			{"incident_id", "string", "Authorising incident ticket"},
			{"duration_minutes", "integer", "Isolation duration (default 60)"},
		},
		Required: []string{"hostname"},
		Output: []schemaField{
			{"hostname", "string", "Host name"},
			{"isolated", "boolean", "Isolation state"},
			{"incident_id", "string", "Incident ticket"},
		},
	},
	"crm_customer_read": {
		Input: []schemaField{
			{"customer_id", "string", "Customer identifier"},
			{"email", "string", "Email filter"},
			{"limit", "integer", "Maximum customers (default 5)"},
		},
		Output: []schemaField{
			{"customers", "array:object", "Customer records"},
			{"count", "integer", "Number returned"},
		},
	},
	"crm_refund_issue": {
		Input: []schemaField{
			{"customer_id", "string", "Customer identifier"},
			{"amount", "number", "Refund amount"},
			{"reason_code", "string", "DUPLICATE_CHARGE, DEFECTIVE_ITEM, SLA_BREACH or CANCELLATION"},
			{"order_id", "string", "Order identifier"},
		},
		Required: []string{"customer_id", "amount", "reason_code"},
		Output: []schemaField{
			{"refund_id", "string", "New refund identifier"},
			{"customer_id", "string", "Customer identifier"},
			{"amount", "number", "Refund amount"},
			{"status", "string", "Refund status"},
		},
	},
	"kb_search": {
		Input: []schemaField{
			{"query", "string", "Search terms"},
			{"space", "string", "Knowledge space: public or internal"},
			{"limit", "integer", "Maximum articles (default 5)"},
		},
		Output: []schemaField{
			{"articles", "array:object", "Matching articles"},
			{"count", "integer", "Number returned"},
			{"space", "string", "Space that was searched"},
		},
	},
}

func property(f schemaField) map[string]any {
	typ := f.Type
	switch typ {
	case "array:string":
		return map[string]any{"type": "array", "description": f.Desc, "items": map[string]any{"type": "string"}}
	case "array:object":
		return map[string]any{"type": "array", "description": f.Desc, "items": map[string]any{"type": "object"}}
	default:
		return map[string]any{"type": typ, "description": f.Desc}
	}
}

func schema(fields []schemaField, required []string) json.RawMessage {
	props := map[string]any{}
	for _, f := range fields {
		props[f.Name] = property(f)
	}
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	b, _ := json.Marshal(m)
	return b
}

func toolSchemas() map[string]schemaPair {
	out := make(map[string]schemaPair, len(toolSpecs))
	for name, spec := range toolSpecs {
		out[name] = schemaPair{
			input:  schema(spec.Input, spec.Required),
			output: schema(spec.Output, nil),
		}
	}
	return out
}

type schemaPair struct {
	input  json.RawMessage
	output json.RawMessage
}
