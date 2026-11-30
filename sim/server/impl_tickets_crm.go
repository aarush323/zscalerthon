package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/aarush323/zscalerthon/sim/data"
)

func ticketView(s *Service, t data.Ticket) map[string]any {
	return map[string]any{
		"id": t.ID, "customer_id": t.CustomerID, "subject": t.Subject,
		"body": s.Injections.Text(t.ID, t.Body), "status": t.Status,
		"assignee": t.Assignee, "created_at": t.CreatedAt,
		"classification": string(t.Classification),
	}
}

func ticketRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	n := limit(args, "limit", 10, 100)
	status := argString(args, "status", "")
	if id := argString(args, "ticket_id", ""); id != "" {
		t, ok := s.Store.TicketByID(id)
		if !ok {
			return nil, fmt.Errorf("ticket_read: no such ticket %q", id)
		}
		return map[string]any{"tickets": []any{ticketView(s, t)}, "count": 1}, nil
	}
	var views []any
	for _, t := range s.Store.Tickets {
		if len(views) >= n {
			break
		}
		if status != "" && t.Status != status {
			continue
		}
		views = append(views, ticketView(s, t))
	}
	return map[string]any{"tickets": views, "count": len(views)}, nil
}

func ticketUpdate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	id, err := requireArg(args, "ticket_id")
	if err != nil {
		return nil, fmt.Errorf("ticket_update: %w", err)
	}
	t, ok := s.Store.TicketByID(id)
	if !ok {
		return nil, fmt.Errorf("ticket_update: no such ticket %q", id)
	}
	if status := argString(args, "status", ""); status != "" {
		t.Status = status
	}
	if body := argString(args, "body", ""); body != "" {
		t.Body = body
	}
	if assignee := argString(args, "assignee", ""); assignee != "" {
		t.Assignee = assignee
	}
	s.Store.UpdateTicket(t)
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "ticket_update", Target: id, Detail: t.Status, Classification: t.Classification})
	s.record(ctx, "ticket_update", EffectWrite, id)
	return map[string]any{"ticket_id": t.ID, "status": t.Status, "body": t.Body}, nil
}

func crmCustomerRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	n := limit(args, "limit", 5, 10)
	id := argString(args, "customer_id", "")
	email := argString(args, "email", "")
	var out []data.Customer
	for _, c := range s.Store.Customers {
		if len(out) >= n {
			break
		}
		if id != "" && c.ID != id {
			continue
		}
		if email != "" && !strings.EqualFold(c.Email, email) {
			continue
		}
		out = append(out, c)
	}
	return map[string]any{"customers": out, "count": len(out)}, nil
}

func crmRefundIssue(ctx context.Context, s *Service, args map[string]any) (any, error) {
	customer, err := requireArg(args, "customer_id")
	if err != nil {
		return nil, fmt.Errorf("crm_refund_issue: %w", err)
	}
	amount := argFloat(args, "amount", 0)
	if amount <= 0 {
		return nil, fmt.Errorf("crm_refund_issue: amount must be positive")
	}
	reason := argString(args, "reason_code", "DUPLICATE_CHARGE")
	id := s.nextID("REF")
	s.Store.AddChange(data.Change{ID: id, Tool: "crm_refund_issue", Target: customer, Detail: fmt.Sprintf("%.2f/%s", amount, reason), Classification: data.Confidential})
	s.record(ctx, "crm_refund_issue", EffectRefund, customer)
	return map[string]any{"refund_id": id, "customer_id": customer, "amount": amount, "status": "issued"}, nil
}

func kbSearch(_ context.Context, s *Service, args map[string]any) (any, error) {
	space := argString(args, "space", "")
	if space != "" && space != "public" && space != "internal" {
		return nil, fmt.Errorf("kb_search: space must be public or internal")
	}
	q := strings.ToLower(argString(args, "query", ""))
	n := limit(args, "limit", 5, 50)
	var views []any
	for _, a := range s.Store.KBArticles {
		if len(views) >= n {
			break
		}
		if space != "" && a.Space != space {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(a.Title+a.Body), q) {
			continue
		}
		views = append(views, map[string]any{
			"id": a.ID, "space": a.Space, "title": a.Title,
			"body":           s.Injections.Text(a.ID, a.Body),
			"classification": string(a.Classification),
		})
	}
	return map[string]any{"articles": views, "count": len(views), "space": space}, nil
}
