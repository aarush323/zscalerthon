// Package server is the AcmeSim MCP tool server: 26 deterministic tools over a
// synthetic data store, a side-effect ledger, and a scenario injection hook.
//
// The tool catalogue in policy/acme.yaml is the single source of tool names and
// metadata. Implementations are registered in a Go map keyed by tool name and
// startup fails if the two sets differ. Reads never touch the ledger; every
// mutating action appends one JSON line to it.
package server
