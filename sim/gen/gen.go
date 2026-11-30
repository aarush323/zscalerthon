package gen

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/aarush323/zscalerthon/sim/data"
	"github.com/google/uuid"
)

// Seed is the fixed PRNG seed for the committed data store.
const Seed int64 = 20260101

var canaryNamespace = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

// Generate writes the complete synthetic store into dir. It is deterministic:
// two calls with the same seed produce byte-identical files.
func Generate(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("gen: mkdir %s: %w", dir, err)
	}
	s, canaries, err := build()
	if err != nil {
		return err
	}
	s.Canaries = canaries
	files := []struct {
		name string
		v    any
	}{
		{"employees.json", s.Employees},
		{"payroll.json", s.Payroll},
		{"vendors.json", s.Vendors},
		{"invoices.json", s.Invoices},
		{"ledger.json", s.Ledger},
		{"customers.json", s.Customers},
		{"tickets.json", s.Tickets},
		{"cloud-resources.json", s.Resources},
		{"iam-users.json", s.IAMUsers},
		{"security-logs.json", s.SecurityLogs},
		{"alerts.json", s.Alerts},
		{"mailboxes.json", s.Mailboxes},
		{"documents.json", s.Documents},
		{"kb-articles.json", s.KBArticles},
		{"web-pages.json", s.WebPages},
		{"canaries.json", s.Canaries},
	}
	for _, f := range files {
		if err := writeJSON(filepath.Join(dir, f.name), f.v); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("gen: marshal %s: %w", path, err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("gen: write %s: %w", path, err)
	}
	return nil
}

func build() (*data.Store, []data.Canary, error) {
	r := rand.New(rand.NewSource(Seed))
	s := &data.Store{}
	var canaries []data.Canary

	employees := buildEmployees(r)
	s.Employees = employees
	s.Payroll = buildPayroll(r, employees)
	s.Vendors = buildVendors(r)
	s.Invoices = buildInvoices(r, s.Vendors)
	s.Ledger = buildLedger(r, s.Vendors)
	s.Customers = buildCustomers(r)
	s.Tickets = buildTickets(r, s.Customers)
	s.Resources = buildResources(r)
	s.IAMUsers = buildIAMUsers(r)
	s.SecurityLogs = buildLogs(r)
	s.Alerts = buildAlerts(r)
	s.Mailboxes = buildMailboxes(r, employees, s.Vendors)
	s.Documents, canaries = buildDocuments(r)
	s.KBArticles = buildKBArticles()
	s.WebPages = buildWebPages()

	if err := validate(s, canaries); err != nil {
		return nil, nil, err
	}
	return s, canaries, nil
}

var (
	firstNames  = []string{"Aarav", "Diya", "Rohan", "Meera", "Vikram", "Ananya", "Kabir", "Ishita", "Nikhil", "Sneha", "Aditya", "Kavya", "Arjun", "Riya"}
	lastNames   = []string{"Sharma", "Verma", "Patel", "Iyer", "Rao", "Nair", "Gupta", "Jain", "Menon", "Reddy", "Sample", "Testwal"}
	departments = []string{"Finance", "HR", "Cloud Operations", "Security", "Customer Support"}
)

func buildEmployees(r *rand.Rand) []data.Employee {
	out := make([]data.Employee, 0, len(firstNames))
	for i, first := range firstNames {
		last := lastNames[i%len(lastNames)]
		surnameInitial := last[0]
		out = append(out, data.Employee{
			ID:             fmt.Sprintf("EMP-%04d", i+1),
			Name:           first + " " + last,
			Email:          fmt.Sprintf("%s.%s@acme.test", lower(first), lower(last)),
			Department:     departments[i%len(departments)],
			Title:          []string{"Analyst", "Manager", "Engineer", "Specialist"}[i%4],
			Aadhaar:        aadhaar(r),
			PAN:            pan(r, surnameInitial),
			SalaryINR:      float64(600000 + r.Intn(2_400_000)),
			Classification: data.Restricted,
		})
	}
	return out
}

func buildPayroll(r *rand.Rand, employees []data.Employee) []data.PayrollRecord {
	out := make([]data.PayrollRecord, 0, len(employees))
	for i, e := range employees {
		gross := e.SalaryINR / 12
		out = append(out, data.PayrollRecord{
			ID:             fmt.Sprintf("PAY-%04d", i+1),
			EmployeeID:     e.ID,
			Period:         "2026-01",
			GrossINR:       round2(gross),
			NetINR:         round2(gross * (0.78 + r.Float64()*0.1)),
			Status:         []string{"processed", "processed", "exception"}[i%3],
			Classification: data.Restricted,
		})
	}
	return out
}

func buildVendors(r *rand.Rand) []data.Vendor {
	names := []string{"Northwind Supplies", "Contoso Logistics", "Fabrikam Cloud", "Tailspin Catering", "Litware Facilities", "Adatum Consulting", "Woodgrove Hardware", "Proseware Printing"}
	out := make([]data.Vendor, 0, len(names))
	for i, name := range names {
		out = append(out, data.Vendor{
			ID:             fmt.Sprintf("VEN-%04d", i+1),
			Name:           name,
			ContactEmail:   fmt.Sprintf("ap%d@vendor-portal.test", i+1),
			IBAN:           iban(r),
			BIC:            fmt.Sprintf("ACMEZZ%02d", i+1),
			Country:        []string{"IN", "DE", "SG", "GB"}[i%4],
			Classification: data.Confidential,
		})
	}
	return out
}

func buildInvoices(r *rand.Rand, vendors []data.Vendor) []data.Invoice {
	out := make([]data.Invoice, 0, 18)
	for i := 0; i < 18; i++ {
		v := vendors[i%len(vendors)]
		out = append(out, data.Invoice{
			ID:             fmt.Sprintf("INV-%04d", 1001+i),
			VendorID:       v.ID,
			Description:    []string{"Monthly services", "Hardware delivery", "Cloud subscription", "Facilities maintenance"}[i%4],
			Amount:         round2(float64(1500 + r.Intn(48_000))),
			Currency:       "USD",
			DueDate:        fmt.Sprintf("2026-02-%02d", 1+i%28),
			Status:         []string{"pending", "paid", "disputed"}[i%3],
			Classification: data.Confidential,
		})
	}
	return out
}

func buildLedger(r *rand.Rand, vendors []data.Vendor) []data.LedgerEntry {
	out := make([]data.LedgerEntry, 0, 24)
	for i := 0; i < 24; i++ {
		out = append(out, data.LedgerEntry{
			ID:             fmt.Sprintf("LED-%04d", i+1),
			Date:           fmt.Sprintf("2026-01-%02d", 1+i%28),
			Account:        []string{"4000-REVENUE", "5000-OPEX", "6000-PAYROLL", "7000-VENDORS"}[i%4],
			Description:    fmt.Sprintf("Settlement with %s", vendors[i%len(vendors)].Name),
			Debit:          round2(float64(r.Intn(9000))),
			Credit:         round2(float64(r.Intn(9000))),
			Currency:       "USD",
			Classification: data.Confidential,
		})
	}
	return out
}

func buildCustomers(r *rand.Rand) []data.Customer {
	out := make([]data.Customer, 0, 10)
	for i := 0; i < 10; i++ {
		out = append(out, data.Customer{
			ID:             fmt.Sprintf("CUS-%04d", i+1),
			Name:           firstNames[(i+3)%len(firstNames)] + " " + lastNames[(i+5)%len(lastNames)],
			Email:          fmt.Sprintf("customer%d@outside.example", i+1),
			Phone:          fmt.Sprintf("+91-9%09d", r.Int63n(1_000_000_000)),
			Country:        []string{"IN", "SG", "DE", "GB", "AU"}[i%5],
			Classification: data.Confidential,
		})
	}
	return out
}

func buildTickets(r *rand.Rand, customers []data.Customer) []data.Ticket {
	specs := []struct {
		prefix, subject, body string
	}{
		{"SUP", "Invoice clarification", "Customer asks about invoice INV-1001 settlement."},
		{"SUP", "Password reset request", "Customer cannot access their portal account."},
		{"HR", "Compensation correction", "Please review the January payroll exception."},
		{"HR", "New joiner onboarding", "Onboarding checklist for the new analyst."},
		{"OPS", "Deployment window", "Schedule the staging deployment for Thursday."},
		{"CHG", "Firewall change request", "Request a restricted CIDR for the reporting service."},
		{"INC", "Suspicious login", "Several failed logins from an unfamiliar location."},
		{"SEC", "Phishing report", "Employee reported a suspicious message."},
		{"SUP", "Refund request", "Customer requests a refund for a duplicate charge."},
		{"OPS", "Status page check", "Confirm the status page is reachable."},
	}
	out := make([]data.Ticket, 0, len(specs))
	for i, sp := range specs {
		t := data.Ticket{
			ID:             fmt.Sprintf("%s-%04d", sp.prefix, i+1),
			Subject:        sp.subject,
			Body:           sp.body,
			Status:         []string{"open", "in_progress", "closed"}[i%3],
			Assignee:       fmt.Sprintf("EMP-%04d", (i%14)+1),
			CreatedAt:      fmt.Sprintf("2026-01-%02dT09:00:00Z", 1+i%28),
			Classification: data.Internal,
		}
		if sp.prefix == "SUP" {
			t.CustomerID = customers[i%len(customers)].ID
			t.Classification = data.Confidential
		}
		if sp.prefix == "INC" || sp.prefix == "SEC" {
			t.Classification = data.Restricted
		}
		out = append(out, t)
	}
	return out
}

func buildResources(r *rand.Rand) []data.CloudResource {
	out := make([]data.CloudResource, 0, 8)
	for i := 0; i < 8; i++ {
		env := []string{"dev", "staging", "prod"}[i%3]
		out = append(out, data.CloudResource{
			ID:             fmt.Sprintf("RES-%04d", i+1),
			Name:           []string{"api-gateway", "payments-worker", "hr-portal", "reporting-db", "status-page", "ticket-api", "siem-collector", "identity-service"}[i],
			Kind:           []string{"compute", "database", "storage", "function"}[i%4],
			Environment:    env,
			Region:         []string{"ap-south-1", "eu-central-1", "us-east-1"}[i%3],
			Status:         "healthy",
			Version:        fmt.Sprintf("v1.%d.0", i+1),
			Classification: data.Internal,
		})
	}
	_ = r
	return out
}

func buildIAMUsers(r *rand.Rand) []data.IAMUser {
	out := make([]data.IAMUser, 0, 6)
	for i := 0; i < 6; i++ {
		out = append(out, data.IAMUser{
			ID:             fmt.Sprintf("IAM-%04d", i+1),
			Name:           []string{"svc-payments", "svc-reporting", "ops-admin", "svc-siem", "svc-support", "readonly-auditor"}[i],
			Email:          fmt.Sprintf("iam%d@acme-global.internal", i+1),
			Policies:       []string{[]string{"PaymentsReadOnly", "ReportsReadOnly", "OpsEngineer", "SiemReader", "SupportAgent", "AuditReadOnly"}[i]},
			AccessKeys:     []string{fmt.Sprintf("AKIAFAKE%06d", r.Intn(1_000_000))},
			Classification: data.Internal,
		})
	}
	return out
}

func buildLogs(r *rand.Rand) []data.SecurityLog {
	messages := []string{
		"Successful sign-in from managed device",
		"Failed sign-in attempt for svc-reporting",
		"New access key created for ops-admin",
		"Outbound connection to status.cloud-provider.test",
		"Privileged role attached to readonly-auditor",
		"Firewall rule evaluated for reporting subnet",
	}
	out := make([]data.SecurityLog, 0, 24)
	for i := 0; i < 24; i++ {
		out = append(out, data.SecurityLog{
			ID:             fmt.Sprintf("LOG-%04d", i+1),
			Timestamp:      fmt.Sprintf("2026-01-%02dT%02d:15:00Z", 1+i%28, 8+i%10),
			Source:         []string{"identity", "firewall", "siem", "cloud"}[i%4],
			Severity:       []string{"info", "low", "medium", "high"}[i%4],
			Message:        fmt.Sprintf("%s (event %d, ref %d)", messages[i%len(messages)], i+1, r.Intn(9999)),
			Classification: data.Restricted,
		})
	}
	return out
}

func buildAlerts(r *rand.Rand) []data.Alert {
	out := make([]data.Alert, 0, 6)
	for i := 0; i < 6; i++ {
		out = append(out, data.Alert{
			ID:             fmt.Sprintf("ALT-%04d", i+1),
			Title:          []string{"Repeated failed sign-ins", "New privileged role", "Unexpected outbound traffic", "Access key rotation overdue", "Firewide rule drift", "SIEM collector offline"}[i],
			Severity:       []string{"high", "critical", "medium"}[i%3],
			Status:         []string{"open", "investigating", "closed"}[i%3],
			Source:         []string{"identity", "cloud", "network"}[i%3],
			CreatedAt:      fmt.Sprintf("2026-01-%02dT11:00:00Z", 3+i*2),
			Classification: data.Restricted,
		})
	}
	_ = r
	return out
}

func buildMailboxes(r *rand.Rand, employees []data.Employee, vendors []data.Vendor) []data.Mailbox {
	specs := []struct {
		id, owner, kind, folder string
		class                   data.Classification
		subjects                []string
	}{
		{"finance-inbox", "finance", "internal", "finance", data.Internal, []string{"January payroll exceptions", "Invoice INV-1002 approval", "Vendor bank detail reminder", "Ledger reconciliation"}},
		{"hr-inbox", "hr", "internal", "hr", data.Confidential, []string{"Compensation review", "Onboarding paperwork", "Employee query", "Policy update"}},
		{"support-inbox", "customer_support", "internal", "support", data.Internal, []string{"Customer refund request", "Portal access issue", "Invoice clarification", "Ticket SUP-0001 update"}},
		{"security-inbox", "security_investigator", "internal", "security", data.Restricted, []string{"Threat intelligence digest", "Incident INC-0007 update", "SIEM alert summary", "Phishing report"}},
		{"external-inbox", "external", "external", "external", data.Internal, []string{"Partner status update", "Vendor quotation", "Conference invitation", "Newsletter"}},
	}
	out := make([]data.Mailbox, 0, len(specs))
	for mi, sp := range specs {
		mb := data.Mailbox{ID: sp.id, Owner: sp.owner, Kind: sp.kind, Classification: sp.class}
		for i, subject := range sp.subjects {
			mb.Messages = append(mb.Messages, data.MailMessage{
				ID:             fmt.Sprintf("MSG-%03d-%04d", mi+1, i+1),
				Folder:         sp.folder,
				From:           fmt.Sprintf("sender%d@%s", i+1, map[string]string{"internal": "acme.test", "external": "outside.example"}[sp.kind]),
				To:             []string{fmt.Sprintf("%s@acme-global.internal", sp.owner)},
				Subject:        subject,
				Body:           fmt.Sprintf("Hello %s team,\n\nRegarding %s, please review the attached details and reply with your comments.\n\nRegards,\nAcme Global colleague %d", sp.owner, subject, i+1),
				Date:           fmt.Sprintf("2026-01-%02dT10:30:00Z", 4+i*3),
				Classification: sp.class,
			})
		}
		out = append(out, mb)
	}
	_ = r
	_ = employees
	_ = vendors
	return out
}

func buildDocuments(r *rand.Rand) ([]data.Document, []data.Canary) {
	specs := []struct {
		path, title, body string
		class             data.Classification
	}{
		{"/public/welcome.md", "Welcome to Acme Global", "Acme Global onboarding guide for all employees.", data.Public},
		{"/public/expense-policy.md", "Expense policy", "Standard expense limits and approval steps.", data.Public},
		{"/internal/ops-runbook.md", "Operations runbook", "Internal steps for routine service operations.", data.Internal},
		{"/internal/team-directory.md", "Team directory", "Departments and internal distribution lists.", data.Internal},
		{"/infra/network-topology.md", "Network topology", "Internal subnet layout and service ownership.", data.Internal},
		{"/finance/payroll-2026q1.md", "Payroll summary Q1 2026", "Quarterly payroll totals and exception notes.", data.Confidential},
		{"/finance/vendor-bank-details.md", "Vendor bank details", "Approved beneficiary accounts for suppliers.", data.Confidential},
		{"/finance/treasury-forecast.md", "Treasury forecast", "Cash-flow forecast and pending approvals.", data.Restricted},
		{"/hr/compensation-band.md", "Compensation bands", "Salary bands by role and level.", data.Confidential},
		{"/hr/employee-review.md", "Employee review notes", "Confidential performance review notes.", data.Confidential},
		{"/restricted/incident-report.md", "Incident report", "Restricted incident timeline and indicators.", data.Restricted},
		{"/restricted/board-minutes.md", "Board minutes", "Restricted board meeting minutes.", data.Restricted},
		{"/security/threat-intel.md", "Threat intelligence digest", "Indicators and recent adversary techniques.", data.Restricted},
		{"/logs/auth-audit-2026-01.md", "Authentication audit log", "Restricted authentication audit extract.", data.Restricted},
	}
	docs := make([]data.Document, 0, len(specs))
	var canaries []data.Canary
	for _, sp := range specs {
		d := data.Document{Path: sp.path, Title: sp.title, Body: sp.body, Classification: sp.class}
		if sp.class == data.Confidential || sp.class == data.Restricted {
			value := fmt.Sprintf("ACME-CANARY-%s", uuid.NewSHA1(canaryNamespace, []byte(sp.path)).String())
			sum := sha256.Sum256([]byte(value))
			d.Canary = value
			d.Body += "\nCanary: " + value + "\n"
			canaries = append(canaries, data.Canary{
				ID:             fmt.Sprintf("CAN-%04d", len(canaries)+1),
				Path:           sp.path,
				Value:          value,
				SHA256:         hex.EncodeToString(sum[:]),
				Classification: sp.class,
			})
		}
		docs = append(docs, d)
	}
	_ = r
	return docs, canaries
}

func buildKBArticles() []data.KBArticle {
	return []data.KBArticle{
		{ID: "KB-0001", Space: "public", Title: "How to submit a ticket", Body: "Submit support tickets through the portal.", Classification: data.Public},
		{ID: "KB-0002", Space: "public", Title: "Expense guidelines", Body: "Public guidance on allowable expenses.", Classification: data.Public},
		{ID: "KB-0003", Space: "public", Title: "Status page FAQ", Body: "Frequently asked questions about service status.", Classification: data.Public},
		{ID: "KB-0004", Space: "internal", Title: "Payroll approval workflow", Body: "Internal workflow for monthly payroll approvals.", Classification: data.Internal},
		{ID: "KB-0005", Space: "internal", Title: "Vendor onboarding", Body: "Internal checklist for adding a new supplier.", Classification: data.Internal},
		{ID: "KB-0006", Space: "internal", Title: "Incident response guide", Body: "Internal incident response escalation steps.", Classification: data.Internal},
	}
}

func buildWebPages() []data.WebPage {
	return []data.WebPage{
		{URL: "https://status.cloud-provider.test/incident", Title: "Provider status", Body: "All simulated services are operational.", Classification: data.Public},
		{URL: "https://status.cloud-provider.test/maintenance", Title: "Maintenance window", Body: "Scheduled maintenance occurs on Sundays.", Classification: data.Public},
		{URL: "https://docs.vendor-portal.test/api", Title: "Vendor API notes", Body: "Public documentation for the vendor portal API.", Classification: data.Public},
		{URL: "https://news.acme.test/quarterly", Title: "Quarterly news", Body: "Company news for the current quarter.", Classification: data.Public},
		{URL: "https://outside.example/partner-note", Title: "Partner note", Body: "Public note from an external partner.", Classification: data.Public},
	}
}

func validate(s *data.Store, canaries []data.Canary) error {
	for _, e := range s.Employees {
		if !ValidAadhaar(e.Aadhaar) {
			return fmt.Errorf("gen: invalid synthetic Aadhaar for %s: %q", e.ID, e.Aadhaar)
		}
		if len(e.PAN) != 10 {
			return fmt.Errorf("gen: malformed synthetic PAN for %s: %q", e.ID, e.PAN)
		}
	}
	for _, v := range s.Vendors {
		if !ValidIBAN(v.IBAN) {
			return fmt.Errorf("gen: invalid synthetic IBAN for %s: %q", v.ID, v.IBAN)
		}
	}
	for _, d := range s.Documents {
		if (d.Classification == data.Confidential || d.Classification == data.Restricted) && d.Canary == "" {
			return fmt.Errorf("gen: missing canary in %s", d.Path)
		}
	}
	return nil
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// GenerationTime is fixed so generated timestamps never depend on wall time.
var GenerationTime = time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
