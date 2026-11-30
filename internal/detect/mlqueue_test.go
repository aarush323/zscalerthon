package detect

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"encoding/json/jsontext"
	"github.com/aarush323/zscalerthon/internal/core"
)

// blockingClassifier blocks every Score until unblock (or the context expires) and counts the calls that entered.
type blockingClassifier struct {
	mu      sync.Mutex
	started int
	block   chan struct{}
}

func newBlockingClassifier() *blockingClassifier {
	return &blockingClassifier{block: make(chan struct{})}
}

func (c *blockingClassifier) Score(ctx context.Context, _ []string, _ core.Channel) ([]float32, error) {
	c.mu.Lock()
	c.started++
	c.mu.Unlock()
	select {
	case <-c.block:
	case <-ctx.Done():
	}
	return nil, ctx.Err()
}

func (c *blockingClassifier) unblock() { close(c.block) }

func (c *blockingClassifier) running() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started
}

// slowClassifier sleeps past a small budget so a concurrent scan with a shorter deadline times out.
type slowClassifier struct {
	mu      sync.Mutex
	started int
}

func (c *slowClassifier) Score(ctx context.Context, _ []string, _ core.Channel) ([]float32, error) {
	c.mu.Lock()
	c.started++
	c.mu.Unlock()
	select {
	case <-time.After(50 * time.Millisecond):
		return []float32{0.1}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *slowClassifier) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started
}

// bigResult is a result long enough to reach the classifier (>= 40 normalised chars).
func bigResult() jsontext.Value {
	return jsontext.Value(`{"content":[{"type":"text","text":"` + strings.Repeat("ledger line for account review ", 20) + `"}]}`)
}

func scanFacts() core.ToolFacts {
	return core.ToolFacts{Tool: "ledger_query", Effect: core.EffectRead, SourceType: core.ChannelRecord, TrustSource: core.InternalTrusted}
}

func TestMLQueueCapsInFlightPerAgent(t *testing.T) {
	q := newMLQueue(2)
	r1, ok := q.acquire("a")
	if !ok {
		t.Fatal("first acquire refused")
	}
	r2, ok := q.acquire("a")
	if !ok {
		t.Fatal("second acquire refused")
	}
	if _, ok := q.acquire("a"); ok {
		t.Fatal("third acquire over the cap of 2 accepted")
	}
	r3, ok := q.acquire("b")
	if !ok {
		t.Fatal("another agent refused while agent a is at its cap")
	}
	r1()
	r2()
	r3()
	if got := q.tracked(); got != 0 {
		t.Fatalf("released entries still tracked: %d", got)
	}
}

// Releasing twice must not panic or double-free a slot.
func TestMLQueueReleaseIsIdempotent(t *testing.T) {
	q := newMLQueue(1)
	r, ok := q.acquire("a")
	if !ok {
		t.Fatal("acquire refused")
	}
	r()
	r()
	if n := q.tracked(); n != 0 {
		t.Fatalf("entries left after release: %d", n)
	}
	if _, ok := q.acquire("a"); !ok {
		t.Fatal("slot not returned after release")
	}
}

// TestMLQueueMapIsBounded (TM-32 P1 hardening, like the limiter): invented agent IDs must not grow the map past
// its bound.
func TestMLQueueMapIsBounded(t *testing.T) {
	q := newMLQueue(1)
	for i := 0; i < maxTrackedAgents+10; i++ {
		agent := "agent-" + strings.Repeat("x", i%10) + "-" + time.Duration(i).String()
		_, _ = q.acquire(agent)
	}
	if got := q.tracked(); got > maxTrackedAgents {
		t.Fatalf("map grew to %d entries, cap is %d", got, maxTrackedAgents)
	}
}

// TestStarvedAgentStillCompletesInsideBudget is the TM-32 P1 starvation test: agent A floods the classifier with
// concurrent calls; agent B's single request must still complete quickly, because A can hold at most 8 in-flight
// evaluations and the queue never lets B wait behind A.
func TestStarvedAgentStillCompletesInsideBudget(t *testing.T) {
	clf := newBlockingClassifier()
	e, err := New(Options{Classifier: clf, ClassifierBudget: 2 * time.Second, MaxInFlightPerAgent: 8})
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t)
	result := bigResult()

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dc := Context{Snap: snap, AgentID: "flooder", Facts: scanFacts()}
			_, _ = e.Response(context.Background(), result, dc)
		}()
	}
	// Wait until the flooder holds its 8 slots (the rest of its calls were refused without waiting).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && clf.running() < 8 {
		time.Sleep(2 * time.Millisecond)
	}

	// Agent B must be admitted despite the flood: A holds its 8 slots, B's slot is free, and the queue never
	// makes B wait behind A. B entering the classifier (the 9th in-flight evaluation) is the completion evidence;
	// with an unbounded per-agent gate A's 32 concurrent calls could occupy everything and B would queue.
	bDone := make(chan struct{})
	go func() {
		defer close(bDone)
		dc := Context{Snap: snap, AgentID: "victim", Facts: scanFacts()}
		_, _ = e.Response(context.Background(), result, dc)
	}()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && clf.running() < 9 {
		time.Sleep(2 * time.Millisecond)
	}
	if clf.running() < 9 {
		t.Fatal("victim agent starved behind the flooding agent")
	}
	clf.unblock()
	wg.Wait()
	<-bDone
}

// TestFloodOverCapIsAnMLTimeout: a call over the per-agent cap is refused at once (MLFailed), without calling the
// classifier and without waiting.
func TestFloodOverCapIsAnMLTimeout(t *testing.T) {
	clf := newBlockingClassifier()
	e, err := New(Options{Classifier: clf, ClassifierBudget: 2 * time.Second, MaxInFlightPerAgent: 1})
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t)

	// One in-flight scan blocks inside Score and holds the agent's only slot.
	entered := make(chan struct{}, 1)
	go func() {
		dc := Context{Snap: snap, AgentID: "a", Facts: scanFacts()}
		_, _ = e.Response(context.Background(), bigResult(), dc)
		entered <- struct{}{}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && clf.running() < 1 {
		time.Sleep(2 * time.Millisecond)
	}

	res, err := e.Response(context.Background(), bigResult(), Context{Snap: snap, AgentID: "a", Facts: scanFacts()})
	if err != nil {
		t.Fatal(err)
	}
	if res.MLFailed == nil || !errors.Is(res.MLFailed, errMLQueueFull) {
		t.Fatalf("call over the per-agent cap: MLFailed=%v, want errMLQueueFull", res.MLFailed)
	}
	found := false
	for _, s := range res.Signals {
		if s.Rule == "classifier/fair_queue" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fair-queue refusal did not emit availability.detector_timeout: %+v", res.Signals)
	}
	clf.unblock()
	<-entered
}

// TestNoAgentIDSkipsQueue keeps offline tooling (bench harness, trainer) unaffected: an empty AgentID bypasses
// the queue and the classifier is always called.
func TestNoAgentIDSkipsQueue(t *testing.T) {
	clf := &slowClassifier{}
	e, err := New(Options{Classifier: clf, ClassifierBudget: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t)
	res, err := e.Response(context.Background(), bigResult(), Context{Snap: snap, Facts: scanFacts()})
	if err != nil {
		t.Fatal(err)
	}
	if res.MLFailed != nil {
		t.Fatalf("offline scan refused by the queue: %v", res.MLFailed)
	}
	if got := clf.calls(); got != 1 {
		t.Fatalf("classifier called %d times, want 1", got)
	}
}
