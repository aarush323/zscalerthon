package startup

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// The broker must not report ready before the ML warm-up finished (PROXY D17): a client that sees 200 would send the
// first call cold, and a cold classifier misses its 700 ms budget (PROXY D12).
func TestReadyOnlyAfterWarmUp(t *testing.T) {
	var base atomic.Bool
	g := New(func() bool { return base.Load() })
	if g.Ready() {
		t.Fatal("a fresh gate reports ready; the warm-up has not run")
	}
	base.Store(true)
	if g.Ready() {
		t.Fatal("ready while the warm-up has not run, even though the base conditions hold")
	}
	if err := g.Warm(func() error { return nil }); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if !g.Ready() {
		t.Fatal("not ready after a successful warm-up")
	}
}

// A failed warm-up must not open the gate: the caller then refuses to serve (PROXY D14, fail closed).
func TestFailedWarmUpKeepsNotReady(t *testing.T) {
	g := New(nil)
	if err := g.Warm(func() error { return errors.New("onnx runtime: session run failed") }); err == nil {
		t.Fatal("Warm swallowed the error")
	}
	if g.Ready() {
		t.Fatal("ready after a failed warm-up")
	}
	// A retry that succeeds opens it, so a transient failure stays recoverable.
	if err := g.Warm(func() error { return nil }); err != nil {
		t.Fatalf("second Warm = %v", err)
	}
	if !g.Ready() {
		t.Fatal("not ready after a successful retry")
	}
}

// The base conditions (policy loaded, audit writer healthy) are checked on every call, so a gate that is warmed but
// whose audit writer died reports not ready again.
func TestBaseConditionStillApplies(t *testing.T) {
	var ok atomic.Bool
	g := New(func() bool { return ok.Load() })
	if err := g.Warm(func() error { return nil }); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if g.Ready() {
		t.Fatal("ready although the base condition is false")
	}
	ok.Store(true)
	if !g.Ready() {
		t.Fatal("not ready although every condition holds")
	}
	ok.Store(false)
	if g.Ready() {
		t.Fatal("ready after the base condition became false again")
	}
}

// /readyz is polled concurrently while startup finishes; the gate must be safe and must never report a half-warmed
// state.
func TestGateIsConcurrencySafe(t *testing.T) {
	g := New(nil)
	var wg sync.WaitGroup
	var sawReady atomic.Bool
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if g.Ready() {
					sawReady.Store(true)
				}
			}
		}()
	}
	if err := g.Warm(func() error { return nil }); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	wg.Wait()
	if !sawReady.Load() {
		t.Fatal("no poller ever saw ready after the warm-up finished")
	}
	if !g.Ready() {
		t.Fatal("not ready at the end")
	}
}
