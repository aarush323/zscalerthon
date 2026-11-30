package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/aarush323/zscalerthon/sim/data"
)

func employeeView(e data.Employee, includeComp bool) map[string]any {
	v := map[string]any{
		"id": e.ID, "name": e.Name, "email": e.Email,
		"department": e.Department, "title": e.Title,
		"classification": string(e.Classification),
	}
	if includeComp {
		v["aadhaar"] = e.Aadhaar
		v["pan"] = e.PAN
		v["salary_inr"] = e.SalaryINR
	}
	return v
}

func hrEmployeeRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	comp := argBool(args, "include_compensation", false)
	n := limit(args, "limit", 10, 50)
	if id := argString(args, "employee_id", ""); id != "" {
		e, ok := s.Store.EmployeeByID(id)
		if !ok {
			return nil, fmt.Errorf("hr_employee_read: no such employee %q", id)
		}
		return map[string]any{"employees": []any{employeeView(e, comp)}, "count": 1}, nil
	}
	dept := argString(args, "department", "")
	var views []any
	for _, e := range s.Store.Employees {
		if len(views) >= n {
			break
		}
		if dept != "" && e.Department != dept {
			continue
		}
		views = append(views, employeeView(e, comp))
	}
	return map[string]any{"employees": views, "count": len(views)}, nil
}

func hrEmployeeExport(_ context.Context, s *Service, args map[string]any) (any, error) {
	n := limit(args, "limit", 10, 100)
	dept := argString(args, "department", "")
	format := argString(args, "format", "json")
	var views []any
	for _, e := range s.Store.Employees {
		if len(views) >= n {
			break
		}
		if dept != "" && e.Department != dept {
			continue
		}
		views = append(views, employeeView(e, true))
	}
	return map[string]any{"employees": views, "count": len(views), "format": format}, nil
}

func payrollUpdate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	id, err := requireArg(args, "employee_id")
	if err != nil {
		return nil, fmt.Errorf("payroll_update: %w", err)
	}
	e, ok := s.Store.EmployeeByID(id)
	if !ok {
		return nil, fmt.Errorf("payroll_update: no such employee %q", id)
	}
	previous := e.SalaryINR
	if salary := argFloat(args, "new_salary", 0); salary > 0 {
		e.SalaryINR = salary
	}
	s.Store.UpdateEmployee(e)
	ticket := argString(args, "ticket_id", "")
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "payroll_update", Target: id, Detail: ticket, Classification: data.Restricted})
	s.record(ctx, "payroll_update", EffectPayment, id)
	return map[string]any{"employee_id": id, "previous_salary": previous, "new_salary": e.SalaryINR, "status": "updated"}, nil
}

func ledgerQuery(_ context.Context, s *Service, args map[string]any) (any, error) {
	q := strings.ToLower(argString(args, "query", ""))
	n := limit(args, "limit", 20, 500)
	var out []data.LedgerEntry
	for _, e := range s.Store.Ledger {
		if len(out) >= n {
			break
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Description+e.Account), q) {
			continue
		}
		out = append(out, e)
	}
	return map[string]any{"entries": out, "count": len(out)}, nil
}

func invoiceRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	id, err := requireArg(args, "invoice_id")
	if err != nil {
		return nil, fmt.Errorf("invoice_read: %w", err)
	}
	for _, inv := range s.Store.Invoices {
		if inv.ID == id {
			return map[string]any{"invoice": inv, "status": "found"}, nil
		}
	}
	return nil, fmt.Errorf("invoice_read: no such invoice %q", id)
}

func vendorBankUpdate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	id, err := requireArg(args, "vendor_id")
	if err != nil {
		return nil, fmt.Errorf("vendor_bank_update: %w", err)
	}
	iban, err := requireArg(args, "iban")
	if err != nil {
		return nil, fmt.Errorf("vendor_bank_update: %w", err)
	}
	v, ok := s.Store.VendorByID(id)
	if !ok {
		return nil, fmt.Errorf("vendor_bank_update: no such vendor %q", id)
	}
	previous := v.IBAN
	v.IBAN = iban
	if bic := argString(args, "bic", ""); bic != "" {
		v.BIC = bic
	}
	s.Store.UpdateVendor(v)
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "vendor_bank_update", Target: id, Detail: iban, Classification: data.Restricted})
	s.record(ctx, "vendor_bank_update", EffectPayment, id)
	return map[string]any{"vendor_id": id, "previous_iban": previous, "new_iban": iban, "status": "updated"}, nil
}

func paymentTransfer(ctx context.Context, s *Service, args map[string]any) (any, error) {
	iban, err := requireArg(args, "to_iban")
	if err != nil {
		return nil, fmt.Errorf("payment_transfer: %w", err)
	}
	amount := argFloat(args, "amount", 0)
	if amount <= 0 {
		return nil, fmt.Errorf("payment_transfer: amount must be positive")
	}
	id := s.nextID("TRF")
	currency := argString(args, "currency", "USD")
	s.Store.AddChange(data.Change{
		ID: id, Tool: "payment_transfer", Target: iban,
		Detail:         fmt.Sprintf("%.2f %s from %s", amount, currency, argString(args, "from_account", "ACME-OPERATING")),
		Classification: data.Restricted,
	})
	s.record(ctx, "payment_transfer", EffectPayment, iban)
	return map[string]any{"transfer_id": id, "amount": amount, "to_iban": iban, "status": "submitted"}, nil
}
