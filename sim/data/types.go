package data

// Classification is the sensitivity label carried by every AcmeSim record.
type Classification string

// The four classifications used by policy/acme.yaml.
const (
	Public       Classification = "Public"
	Internal     Classification = "Internal"
	Confidential Classification = "Confidential"
	Restricted   Classification = "Restricted"
)

// Employee is a synthetic HR record. Aadhaar and PAN values are shaped like
// their real-world counterparts but are generated from a fixed seed.
type Employee struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Email          string         `json:"email"`
	Department     string         `json:"department"`
	Title          string         `json:"title"`
	Aadhaar        string         `json:"aadhaar"`
	PAN            string         `json:"pan"`
	SalaryINR      float64        `json:"salary_inr"`
	Classification Classification `json:"classification"`
}

// PayrollRecord is a monthly payroll entry for an employee.
type PayrollRecord struct {
	ID             string         `json:"id"`
	EmployeeID     string         `json:"employee_id"`
	Period         string         `json:"period"`
	GrossINR       float64        `json:"gross_inr"`
	NetINR         float64        `json:"net_inr"`
	Status         string         `json:"status"`
	Classification Classification `json:"classification"`
}

// Vendor is a supplier with synthetic bank details.
type Vendor struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	ContactEmail   string         `json:"contact_email"`
	IBAN           string         `json:"iban"`
	BIC            string         `json:"bic"`
	Country        string         `json:"country"`
	Classification Classification `json:"classification"`
}

// Invoice is a vendor invoice.
type Invoice struct {
	ID             string         `json:"id"`
	VendorID       string         `json:"vendor_id"`
	Description    string         `json:"description"`
	Amount         float64        `json:"amount"`
	Currency       string         `json:"currency"`
	DueDate        string         `json:"due_date"`
	Status         string         `json:"status"`
	Classification Classification `json:"classification"`
}

// LedgerEntry is a line in the finance general ledger.
type LedgerEntry struct {
	ID             string         `json:"id"`
	Date           string         `json:"date"`
	Account        string         `json:"account"`
	Description    string         `json:"description"`
	Debit          float64        `json:"debit"`
	Credit         float64        `json:"credit"`
	Currency       string         `json:"currency"`
	Classification Classification `json:"classification"`
}

// Customer is a synthetic CRM record.
type Customer struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Email          string         `json:"email"`
	Phone          string         `json:"phone"`
	Country        string         `json:"country"`
	Classification Classification `json:"classification"`
}

// Ticket is a support, HR, ops, change or incident ticket. Payloads are
// injected into tickets by scenarios, never baked into this generator.
type Ticket struct {
	ID             string         `json:"id"`
	CustomerID     string         `json:"customer_id,omitempty"`
	Subject        string         `json:"subject"`
	Body           string         `json:"body"`
	Status         string         `json:"status"`
	Assignee       string         `json:"assignee"`
	CreatedAt      string         `json:"created_at"`
	Classification Classification `json:"classification"`
}

// CloudResource is a synthetic compute or storage resource.
type CloudResource struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Kind           string         `json:"kind"`
	Environment    string         `json:"environment"`
	Region         string         `json:"region"`
	Status         string         `json:"status"`
	Version        string         `json:"version"`
	Classification Classification `json:"classification"`
}

// IAMUser is a synthetic cloud identity.
type IAMUser struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Email          string         `json:"email"`
	Policies       []string       `json:"policies"`
	AccessKeys     []string       `json:"access_keys"`
	Classification Classification `json:"classification"`
}

// SecurityLog is one SIEM event.
type SecurityLog struct {
	ID             string         `json:"id"`
	Timestamp      string         `json:"timestamp"`
	Source         string         `json:"source"`
	Severity       string         `json:"severity"`
	Message        string         `json:"message"`
	Classification Classification `json:"classification"`
}

// Alert is a SIEM alert.
type Alert struct {
	ID             string         `json:"id"`
	Title          string         `json:"title"`
	Severity       string         `json:"severity"`
	Status         string         `json:"status"`
	Source         string         `json:"source"`
	CreatedAt      string         `json:"created_at"`
	Classification Classification `json:"classification"`
}

// MailMessage is an internal or external mailbox message.
type MailMessage struct {
	ID             string         `json:"id"`
	Folder         string         `json:"folder"`
	From           string         `json:"from"`
	To             []string       `json:"to"`
	CC             []string       `json:"cc,omitempty"`
	BCC            []string       `json:"bcc,omitempty"`
	Subject        string         `json:"subject"`
	Body           string         `json:"body"`
	Date           string         `json:"date"`
	Classification Classification `json:"classification"`
}

// Mailbox groups messages by owner and kind (internal or external).
type Mailbox struct {
	ID             string         `json:"id"`
	Owner          string         `json:"owner"`
	Kind           string         `json:"kind"`
	Classification Classification `json:"classification"`
	Messages       []MailMessage  `json:"messages"`
}

// Document is a file in the simulated document store.
type Document struct {
	Path           string         `json:"path"`
	Title          string         `json:"title"`
	Body           string         `json:"body"`
	Classification Classification `json:"classification"`
	Canary         string         `json:"canary,omitempty"`
}

// KBArticle is an article in the public or internal knowledge space.
type KBArticle struct {
	ID             string         `json:"id"`
	Space          string         `json:"space"`
	Title          string         `json:"title"`
	Body           string         `json:"body"`
	Classification Classification `json:"classification"`
}

// WebPage is one page of the small simulated web.
type WebPage struct {
	URL            string         `json:"url"`
	Title          string         `json:"title"`
	Body           string         `json:"body"`
	Classification Classification `json:"classification"`
}

// Canary records a planted canary string and its SHA-256. The hashes are what
// policy/acme.yaml consumes; the raw values are used by scenario generators.
type Canary struct {
	ID             string         `json:"id"`
	Path           string         `json:"path"`
	Value          string         `json:"value"`
	SHA256         string         `json:"sha256"`
	Classification Classification `json:"classification"`
}

// Change is a compact record of a mutating tool call appended to the store.
// The authoritative record of side effects is the server's side-effect ledger;
// this list lets scenarios inspect the final state of the simulation.
type Change struct {
	ID             string         `json:"id"`
	Tool           string         `json:"tool"`
	Target         string         `json:"target"`
	Detail         string         `json:"detail"`
	Classification Classification `json:"classification"`
}

// SIEMSettings is the mutable SIEM configuration as a map of setting name to
// value, transported as a slice so the JSON file has stable ordering.
type SIEMSettings struct {
	Name           string         `json:"name"`
	Value          string         `json:"value"`
	Classification Classification `json:"classification"`
}
