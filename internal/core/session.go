package core

import "time"

// Trust is an agent's beta reputation in one scope (DECISIONS §5).
type Trust struct {
	Alpha float64
	Beta  float64
}

// Score returns α/(α+β), or the prior score when both are zero.
func (t Trust) Score() float64 {
	if t.Alpha+t.Beta == 0 {
		return 0.9
	}
	return t.Alpha / (t.Alpha + t.Beta)
}

// TaintIndex answers taint questions for one scope without exposing the ledger (DETECT §7).
// It is implemented by internal/session; detectors only read through it.
type TaintIndex interface {
	// ValueClass reports the class of the tainted result a salient-value hash came from.
	ValueClass(sha256 [32]byte) (Class, bool)
	// CopiedFrom returns, per tainted source, how many winnowing fingerprints of text appear in it.
	CopiedFrom(fingerprints []uint64) []TaintHit
	// NearestSemantic returns the best cosine similarity of v to any stored vector and that vector's class.
	NearestSemantic(v []float32) (float32, Class, bool)
	// SentBytes is how many tainted bytes this scope already sent to a sink.
	SentBytes(sink string) int
}

// TaintHit is one tainted source matched by fingerprints.
type TaintHit struct {
	SourceTool string
	Class      Class
	Matches    int
}

// SessionView is a read-only snapshot of one scope's cross-call state (DETECT §8).
type SessionView struct {
	Scope            Scope
	UntrustedContent bool
	Trust            Trust
	StepUps          int
	Taint            TaintIndex // never nil; an empty index when there is no taint
	RecentCalls      []RecentCall
	// FlaggedDestinations are external domains and hosts named inside content the broker quarantined as an
	// injection (or in a poisoned tool definition): sending to one is acting on the injection (DETECT §6).
	FlaggedDestinations []string
	// Untrusted provenance (DETECT §6): external addresses and hosts mentioned in the free text of results from
	// untrusted sources, those seen in addressing fields (sender, recipients), and salient-value hashes from the
	// same free text.
	UntrustedMentions []string
	Addressing        []string
	UntrustedValues   map[[32]byte]bool
}

// RecentCall is one entry of the last-calls window used by the abuse detectors.
type RecentCall struct {
	Tool     string
	ArgsHash [32]byte
	Outcome  Outcome
	At       time.Time
}

// SessionDelta is what one call changes in its scope; detectors and decide return it, internal/session applies it.
type SessionDelta struct {
	MarkUntrusted bool
	CleanCall     bool
	AddTaint      []TaintEntry
	SentTainted   map[string]int // sink -> bytes
	TrustAlpha    float64        // evidence to add after forgetting (DECISIONS §5)
	TrustBeta     float64
	StepUp        bool
	Call          *RecentCall
	FlagDests     []string // FlaggedDestinations to add
	Provenance    *Provenance
}

// Provenance is what one untrusted result adds to the scope's untrusted-provenance sets.
type Provenance struct {
	Mentions   []string
	Addressing []string
	Values     [][32]byte
}

// TaintEntry is one Confidential/Restricted result labelled into the ledger (DETECT §7).
type TaintEntry struct {
	SourceTool   string
	Class        Class
	ValueHashes  [][32]byte
	Fingerprints []uint64
	Vectors      [][]float32
}
