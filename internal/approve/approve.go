// Package approve implements the STEP-UP approver seam (PROXY D11): an HTTP approver (the organisers' step-up
// approver once its contract is known; sim/approver in tests) and a deny-all approver.
package approve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

// Deny refuses every step-up (the default when no approver URL is configured).
type Deny struct{}

// Kind names the approver in audit records.
func (Deny) Kind() string { return "deny" }

// Approve always denies.
func (Deny) Approve(context.Context, gateway.ApprovalRequest) (gateway.ApprovalAnswer, error) {
	return gateway.ApprovalAnswer{Approved: false, ApproverID: "deny", Reason: "no approver configured"}, nil
}

// HTTP posts approval requests to an approver URL. It never follows redirects and bounds the answer size.
type HTTP struct {
	url    string
	client *http.Client
}

// NewHTTP returns an HTTP approver for url (http or https, validated by config).
func NewHTTP(url string) *HTTP {
	return &HTTP{url: url, client: &http.Client{
		Timeout:       25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Kind names the approver in audit records.
func (*HTTP) Kind() string { return "sandbox" }

// Approve sends the request and decodes {"approved","approver_id","reason"}. Any error is a denial by the caller.
func (h *HTTP) Approve(ctx context.Context, req gateway.ApprovalRequest) (gateway.ApprovalAnswer, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return gateway.ApprovalAnswer{}, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return gateway.ApprovalAnswer{}, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(r)
	if err != nil {
		return gateway.ApprovalAnswer{}, fmt.Errorf("approver: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return gateway.ApprovalAnswer{}, fmt.Errorf("approver: status %d", resp.StatusCode)
	}
	var ans gateway.ApprovalAnswer
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<10))
	if err := dec.Decode(&ans); err != nil {
		return gateway.ApprovalAnswer{}, errors.New("approver: malformed answer")
	}
	return ans, nil
}
