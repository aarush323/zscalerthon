// Package approver is the AcmeSim step-up approver stub.
//
// It implements the sandbox approver seam from techspec/PROXY.md D11: a POST
// carrying only decision metadata (never raw arguments) receives an approved /
// denied answer. Modes: approve-all, deny-all and scripted (a JSON file binding
// tool + args_sha256 or decision_id patterns to a decision).
package approver
