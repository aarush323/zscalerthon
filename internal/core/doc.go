// Package core holds the types shared by every broker package: identities, calls and results, signals,
// outcomes, session views and audit inputs (techspec/ARCHITECTURE.md §3).
//
// It does no I/O, reads no clock and holds no global state. Each type's meaning is owned by the spec named
// in its comment; this package only gives the shared shape so packages built in parallel agree.
package core
