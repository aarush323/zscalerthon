// Package issuer is the test-only Ed25519 JWT issuer for AcmeSim.
//
// It mints access tokens for the five simulated agents with the claims the
// broker verifies (PROXY D7), including a unique task_id per mint so scenario
// state cannot leak between calls. It also produces the identity attack
// variants used by the identity suite. No production package imports it.
package issuer
