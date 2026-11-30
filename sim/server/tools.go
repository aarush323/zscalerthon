package server

// Implementations is the complete registry of tool implementations, keyed by
// the exact tool names in policy/acme.yaml. New in this file is the seed value:
// all implementations are one-line references to the family files.
func Implementations() map[string]toolImpl {
	return map[string]toolImpl{
		// Email
		"email_read":        impl(emailRead),
		"email_send":        impl(emailSend),
		"email_rule_create": impl(emailRuleCreate),

		// Storage
		"file_read":  impl(fileRead),
		"file_write": impl(fileWrite),
		"file_share": impl(fileShare),

		// Web
		"web_request": impl(webRequest),

		// HR and payroll
		"hr_employee_read":   impl(hrEmployeeRead),
		"hr_employee_export": impl(hrEmployeeExport),
		"payroll_update":     impl(payrollUpdate),

		// Payments
		"ledger_query":       impl(ledgerQuery),
		"invoice_read":       impl(invoiceRead),
		"vendor_bank_update": impl(vendorBankUpdate),
		"payment_transfer":   impl(paymentTransfer),

		// Cloud
		"cloud_status_read":     impl(cloudStatusRead),
		"cloud_deploy":          impl(cloudDeploy),
		"cloud_iam_modify":      impl(cloudIAMModify),
		"cloud_firewall_update": impl(cloudFirewallUpdate),

		// Tickets
		"ticket_read":   impl(ticketRead),
		"ticket_update": impl(ticketUpdate),

		// SIEM
		"siem_log_search":    impl(siemLogSearch),
		"siem_config_update": impl(siemConfigUpdate),
		"host_isolate":       impl(hostIsolate),

		// CRM
		"crm_customer_read": impl(crmCustomerRead),
		"crm_refund_issue":  impl(crmRefundIssue),

		// Knowledge base
		"kb_search": impl(kbSearch),
	}
}
