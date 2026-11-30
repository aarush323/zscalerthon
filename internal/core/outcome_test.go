package core

import "testing"

func TestOutcomeRoundTripAndOrder(t *testing.T) {
	for _, o := range []Outcome{Allow, AllowWithMonitoring, StepUpValidation, Block} {
		b, err := o.MarshalText()
		if err != nil {
			t.Fatalf("marshal %v: %v", o, err)
		}
		var got Outcome
		if err := got.UnmarshalText(b); err != nil || got != o {
			t.Fatalf("round trip %v: got %v err %v", o, got, err)
		}
	}
	for short, want := range map[string]Outcome{"MONITOR": AllowWithMonitoring, "STEP_UP": StepUpValidation} {
		if got, err := ParseOutcome(short); err != nil || got != want {
			t.Fatalf("parse %q: got %v err %v", short, got, err)
		}
	}
	if Stricter(StepUpValidation, AllowWithMonitoring) != StepUpValidation || Stricter(Allow, Block) != Block {
		t.Fatal("Stricter does not follow the outcome order")
	}
	if _, err := ParseOutcome("DENY"); err == nil {
		t.Fatal("unknown outcome accepted")
	}
}

func TestClassParse(t *testing.T) {
	for _, n := range []string{"Public", "Internal", "Confidential", "Restricted"} {
		c, err := ParseClass(n)
		if err != nil || c.String() != n {
			t.Fatalf("class %q: got %v err %v", n, c, err)
		}
	}
	if Restricted <= Confidential {
		t.Fatal("classes must be ordered by sensitivity")
	}
	if _, err := ParseClass("restricted"); err == nil {
		t.Fatal("class names are case-sensitive")
	}
}
