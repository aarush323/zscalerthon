// Package data holds the synthetic Acme Global data store used by AcmeSim.
//
// The JSON files in this directory are generated once by sim/gen with a fixed
// seed and committed; they are never produced at server startup. Every record
// has a classification, and every Confidential or Restricted document carries
// a synthetic canary whose SHA-256 is recorded in canaries.json. All names,
// identifiers, addresses and numbers are fabricated for testing.
//
// The Store type provides synchronized accessors: write tools mutate the store
// through its methods so that concurrent MCP sessions are race-free.
package data
