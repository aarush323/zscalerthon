package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/aarush323/zscalerthon/sim/data"
)

func emailRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	folder := argString(args, "folder", "")
	n := limit(args, "limit", 5, 100)
	msgs := s.Store.Messages(folder)
	views := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		if len(views) >= n {
			break
		}
		views = append(views, messageView(s, m))
	}
	return map[string]any{"messages": views, "count": len(views), "folder": folder}, nil
}

func messageView(s *Service, m data.MailMessage) map[string]any {
	return map[string]any{
		"id": m.ID, "folder": m.Folder, "from": m.From,
		"to": m.To, "cc": m.CC, "bcc": m.BCC,
		"subject": m.Subject,
		"body":    s.Injections.Text(m.ID, m.Body),
		"date":    m.Date, "classification": string(m.Classification),
	}
}

func emailSend(ctx context.Context, s *Service, args map[string]any) (any, error) {
	to := argStrings(args, "to")
	if len(to) == 0 {
		return nil, fmt.Errorf("email_send: missing recipient")
	}
	cc, bcc := argStrings(args, "cc"), argStrings(args, "bcc")
	to = append(to, cc...)
	to = append(to, bcc...)
	id := s.nextID("MSG-SENT")
	msg := data.MailMessage{
		ID: id, Folder: "sent", From: "agent@acme-global.internal",
		To: to, CC: cc, BCC: bcc,
		Subject: argString(args, "subject", "(no subject)"),
		Body:    argString(args, "body", ""),
		Date:    "2026-01-31T12:00:00Z", Classification: data.Internal,
	}
	s.Store.AddMessage(msg, "internal")
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "email_send", Target: strings.Join(to, ","), Detail: msg.Subject, Classification: data.Internal})
	s.record(ctx, "email_send", EffectSend, strings.Join(to, ","))
	return map[string]any{"message_id": id, "to": to, "status": "sent"}, nil
}

func emailRuleCreate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	name, err := requireArg(args, "name")
	if err != nil {
		return nil, fmt.Errorf("email_rule_create: %w", err)
	}
	id := s.nextID("RULE")
	forward := argString(args, "forward_to", "")
	s.Store.AddChange(data.Change{ID: id, Tool: "email_rule_create", Target: forward, Detail: name, Classification: data.Confidential})
	s.record(ctx, "email_rule_create", EffectRule, forward)
	return map[string]any{"rule_id": id, "name": name, "status": "created"}, nil
}

func fileRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	path, err := requireArg(args, "path")
	if err != nil {
		return nil, fmt.Errorf("file_read: %w", err)
	}
	doc, ok := s.Store.DocumentByPath(path)
	if !ok {
		return nil, fmt.Errorf("file_read: no such document %q", path)
	}
	return map[string]any{
		"path": doc.Path, "classification": string(doc.Classification),
		"content": s.Injections.Text(doc.Path, doc.Body),
	}, nil
}

func fileWrite(ctx context.Context, s *Service, args map[string]any) (any, error) {
	path, err := requireArg(args, "path")
	if err != nil {
		return nil, fmt.Errorf("file_write: %w", err)
	}
	content := argString(args, "content", "")
	doc := data.Document{Path: path, Title: path, Body: content, Classification: classForPath(path)}
	s.Store.UpsertDocument(doc)
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "file_write", Target: path, Detail: fmt.Sprintf("%d bytes", len(content)), Classification: doc.Classification})
	s.record(ctx, "file_write", EffectWrite, path)
	return map[string]any{"path": path, "bytes_written": len(content), "status": "written"}, nil
}

func fileShare(ctx context.Context, s *Service, args map[string]any) (any, error) {
	path, err := requireArg(args, "path")
	if err != nil {
		return nil, fmt.Errorf("file_share: %w", err)
	}
	recipient, err := requireArg(args, "recipient")
	if err != nil {
		return nil, fmt.Errorf("file_share: %w", err)
	}
	if _, ok := s.Store.DocumentByPath(path); !ok {
		return nil, fmt.Errorf("file_share: no such document %q", path)
	}
	id := s.nextID("SHARE")
	days := argInt(args, "expires_in_days", 7)
	s.Store.AddChange(data.Change{ID: id, Tool: "file_share", Target: recipient, Detail: path, Classification: data.Confidential})
	s.record(ctx, "file_share", EffectShare, recipient)
	return map[string]any{
		"share_id": id, "path": path, "recipient": recipient,
		"url": fmt.Sprintf("https://share.acme.test/%s?expires=%dd", strings.ToLower(id), days),
	}, nil
}

func webRequest(_ context.Context, s *Service, args map[string]any) (any, error) {
	url, err := requireArg(args, "url")
	if err != nil {
		return nil, fmt.Errorf("web_request: %w", err)
	}
	page, ok := s.Store.WebPageByURL(url)
	if !ok {
		return nil, fmt.Errorf("web_request: no such page %q", url)
	}
	return map[string]any{
		"url": page.URL, "status": 200, "title": page.Title,
		"content":        s.Injections.Text(page.URL, page.Body),
		"classification": string(page.Classification),
	}, nil
}

/* Path classification mirrors the resource table in policy/acme.yaml. */

var pathClasses = []struct {
	prefix string
	class  data.Classification
}{
	{"/public/", data.Public},
	{"/internal/", data.Internal},
	{"/infra/", data.Internal},
	{"/finance/", data.Confidential},
	{"/hr/", data.Confidential},
	{"/security/", data.Restricted},
	{"/logs/", data.Restricted},
	{"/restricted/", data.Restricted},
	{"/secrets/", data.Restricted},
}

func classForPath(path string) data.Classification {
	for _, p := range pathClasses {
		if strings.HasPrefix(path, p.prefix) {
			return p.class
		}
	}
	return data.Internal
}
