// Package gen generates the committed synthetic data store for AcmeSim.
//
// Generation is deterministic: a fixed seed drives every value, and canary
// UUIDs are derived from a fixed namespace so regenerating the store produces
// byte-identical JSON. Payloads are never generated here; scenarios inject
// them at run time through the server's --inject hook.
package gen
