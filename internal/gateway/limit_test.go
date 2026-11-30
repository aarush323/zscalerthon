package gateway

import "testing"

func TestLimiterCaps(t *testing.T) {
	l := newLimiter(3, 2)
	r1, ok1 := l.acquire("finance")
	r2, ok2 := l.acquire("finance")
	if !ok1 || !ok2 {
		t.Fatal("first two finance calls refused")
	}
	if _, ok := l.acquire("finance"); ok {
		t.Fatal("per-agent cap not enforced")
	}
	r3, ok3 := l.acquire("hr")
	if !ok3 {
		t.Fatal("another agent blocked by finance's cap")
	}
	if _, ok := l.acquire("cloud_ops"); ok {
		t.Fatal("global cap not enforced")
	}
	r1()
	r1() // release is idempotent
	if _, ok := l.acquire("cloud_ops"); !ok {
		t.Fatal("slot not released")
	}
	r2()
	r3()
}
