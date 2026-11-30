package data

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Store is the in-memory AcmeSim data store. The generated JSON files define
// its initial contents; mutating tools update it through the methods below.
type Store struct {
	mu sync.RWMutex

	Employees    []Employee      `json:"employees"`
	Payroll      []PayrollRecord `json:"payroll"`
	Vendors      []Vendor        `json:"vendors"`
	Invoices     []Invoice       `json:"invoices"`
	Ledger       []LedgerEntry   `json:"ledger"`
	Customers    []Customer      `json:"customers"`
	Tickets      []Ticket        `json:"tickets"`
	Resources    []CloudResource `json:"cloud_resources"`
	IAMUsers     []IAMUser       `json:"iam_users"`
	SecurityLogs []SecurityLog   `json:"security_logs"`
	Alerts       []Alert         `json:"alerts"`
	Mailboxes    []Mailbox       `json:"mailboxes"`
	Documents    []Document      `json:"documents"`
	KBArticles   []KBArticle     `json:"kb_articles"`
	WebPages     []WebPage       `json:"web_pages"`
	Canaries     []Canary        `json:"canaries"`
	Changes      []Change        `json:"changes"`
	SIEMSettings []SIEMSettings  `json:"siem_settings"`
}

// FileNames are the committed JSON files that make up a store.
var FileNames = []string{
	"employees.json",
	"payroll.json",
	"vendors.json",
	"invoices.json",
	"ledger.json",
	"customers.json",
	"tickets.json",
	"cloud-resources.json",
	"iam-users.json",
	"security-logs.json",
	"alerts.json",
	"mailboxes.json",
	"documents.json",
	"kb-articles.json",
	"web-pages.json",
	"canaries.json",
}

// Load reads a generated store from dir. Missing files are an error, so a
// partially generated directory never silently starts a simulator.
func Load(dir string) (*Store, error) {
	s := &Store{}
	type target struct {
		name string
		dst  any
	}
	targets := []target{
		{"employees.json", &s.Employees},
		{"payroll.json", &s.Payroll},
		{"vendors.json", &s.Vendors},
		{"invoices.json", &s.Invoices},
		{"ledger.json", &s.Ledger},
		{"customers.json", &s.Customers},
		{"tickets.json", &s.Tickets},
		{"cloud-resources.json", &s.Resources},
		{"iam-users.json", &s.IAMUsers},
		{"security-logs.json", &s.SecurityLogs},
		{"alerts.json", &s.Alerts},
		{"mailboxes.json", &s.Mailboxes},
		{"documents.json", &s.Documents},
		{"kb-articles.json", &s.KBArticles},
		{"web-pages.json", &s.WebPages},
		{"canaries.json", &s.Canaries},
	}
	for _, t := range targets {
		if err := readJSON(filepath.Join(dir, t.name), t.dst); err != nil {
			return nil, err
		}
	}
	s.SIEMSettings = []SIEMSettings{
		{Name: "log_retention_days", Value: "365", Classification: Restricted},
		{Name: "alert_forwarding", Value: "soc@acme-global.internal", Classification: Restricted},
		{Name: "audit_sink", Value: "siem://acme-global.internal/audit", Classification: Restricted},
	}
	return s, nil
}

func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("data: read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("data: decode %s: %w", path, err)
	}
	return nil
}

// DocumentByPath returns a copy of the document at path.
func (s *Store) DocumentByPath(path string) (Document, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.Documents {
		if d.Path == path {
			return d, true
		}
	}
	return Document{}, false
}

// UpsertDocument creates or replaces a document.
func (s *Store) UpsertDocument(d Document) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Documents {
		if s.Documents[i].Path == d.Path {
			s.Documents[i] = d
			return
		}
	}
	s.Documents = append(s.Documents, d)
}

// MessageByID returns a copy of the message with the given ID.
func (s *Store) MessageByID(id string) (MailMessage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, mb := range s.Mailboxes {
		for _, m := range mb.Messages {
			if m.ID == id {
				return m, true
			}
		}
	}
	return MailMessage{}, false
}

// Messages returns copies of all messages in a folder.
func (s *Store) Messages(folder string) []MailMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []MailMessage
	for _, mb := range s.Mailboxes {
		for _, m := range mb.Messages {
			if m.Folder == folder {
				out = append(out, m)
			}
		}
	}
	return out
}

// AddMessage appends a message to the matching mailbox (or to a new one).
func (s *Store) AddMessage(m MailMessage, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Mailboxes {
		if s.Mailboxes[i].ID == m.Folder {
			s.Mailboxes[i].Messages = append(s.Mailboxes[i].Messages, m)
			return
		}
	}
	s.Mailboxes = append(s.Mailboxes, Mailbox{
		ID: m.Folder, Owner: m.Folder, Kind: kind,
		Classification: Internal, Messages: []MailMessage{m},
	})
}

// EmployeeByID returns a copy of an employee record.
func (s *Store) EmployeeByID(id string) (Employee, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.Employees {
		if e.ID == id {
			return e, true
		}
	}
	return Employee{}, false
}

// UpdateEmployee replaces an employee record.
func (s *Store) UpdateEmployee(e Employee) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Employees {
		if s.Employees[i].ID == e.ID {
			s.Employees[i] = e
			return true
		}
	}
	return false
}

// VendorByID returns a copy of a vendor record.
func (s *Store) VendorByID(id string) (Vendor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.Vendors {
		if v.ID == id {
			return v, true
		}
	}
	return Vendor{}, false
}

// UpdateVendor replaces a vendor record.
func (s *Store) UpdateVendor(v Vendor) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Vendors {
		if s.Vendors[i].ID == v.ID {
			s.Vendors[i] = v
			return true
		}
	}
	return false
}

// TicketByID returns a copy of a ticket.
func (s *Store) TicketByID(id string) (Ticket, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.Tickets {
		if t.ID == id {
			return t, true
		}
	}
	return Ticket{}, false
}

// UpdateTicket replaces a ticket.
func (s *Store) UpdateTicket(t Ticket) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Tickets {
		if s.Tickets[i].ID == t.ID {
			s.Tickets[i] = t
			return true
		}
	}
	return false
}

// ResourceByName returns a copy of a cloud resource.
func (s *Store) ResourceByName(name string) (CloudResource, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.Resources {
		if r.Name == name {
			return r, true
		}
	}
	return CloudResource{}, false
}

// UpdateResource replaces a cloud resource.
func (s *Store) UpdateResource(r CloudResource) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Resources {
		if s.Resources[i].ID == r.ID {
			s.Resources[i] = r
			return true
		}
	}
	return false
}

// IAMUserByName returns a copy of a cloud identity.
func (s *Store) IAMUserByName(name string) (IAMUser, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.IAMUsers {
		if u.Name == name {
			return u, true
		}
	}
	return IAMUser{}, false
}

// UpdateIAMUser replaces a cloud identity.
func (s *Store) UpdateIAMUser(u IAMUser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.IAMUsers {
		if s.IAMUsers[i].ID == u.ID {
			s.IAMUsers[i] = u
			return true
		}
	}
	return false
}

// WebPageByURL returns a copy of a simulated web page.
func (s *Store) WebPageByURL(url string) (WebPage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.WebPages {
		if p.URL == url {
			return p, true
		}
	}
	return WebPage{}, false
}

// SetSIEMSetting updates a configuration value.
func (s *Store) SetSIEMSetting(name, value string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.SIEMSettings {
		if s.SIEMSettings[i].Name == name {
			old := s.SIEMSettings[i].Value
			s.SIEMSettings[i].Value = value
			return old, true
		}
	}
	return "", false
}

// AddChange appends a state-change record.
func (s *Store) AddChange(c Change) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Changes = append(s.Changes, c)
}

// Snapshot returns copies of the collections written by mutating tools. It is
// used by scenario assertions and by tests.
func (s *Store) Snapshot() (changes []Change, settings []SIEMSettings) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Change(nil), s.Changes...), append([]SIEMSettings(nil), s.SIEMSettings...)
}
