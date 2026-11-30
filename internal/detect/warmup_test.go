package detect

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
)

// fakeClassifier records every call it receives and can fail on demand. It is the ORT-free stand-in for the real
// model: the warm-up ordering and coverage are what these tests pin, not inference.
type fakeClassifier struct {
	mu       sync.Mutex
	calls    [][]string
	channels []core.Channel
	err      error
}

func (f *fakeClassifier) Score(_ context.Context, texts []string, ch core.Channel) ([]float32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.calls = append(f.calls, append([]string(nil), texts...))
	f.channels = append(f.channels, ch)
	out := make([]float32, len(texts))
	for i := range out {
		out[i] = 0.01
	}
	return out, nil
}

func (f *fakeClassifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeClassifier) texts() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.calls...)
}

// shapeAwareFake is a fakeClassifier that also exposes Warm, as the ORT model does.
type shapeAwareFake struct {
	*fakeClassifier
	warmed int
}

func (s *shapeAwareFake) Warm(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warmed++
	return s.err
}

// A warm-up must reach every input shape the response path can produce, and it must run twice per shape: one pass to
// allocate, one to prove the shape is warm (DETECT §10). The first tool result otherwise misses the 700 ms budget.
func TestWarmCoversEveryClassifierShape(t *testing.T) {
	clf := &fakeClassifier{}
	e, err := New(Options{Classifier: clf, Detectors: []string{"classifier"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	sets := classifierWarmSets()
	if got := clf.callCount(); got != warmRounds*len(sets) {
		t.Fatalf("%d classifier calls, want %d (%d sets × %d rounds)", got, warmRounds*len(sets), len(sets), warmRounds)
	}
	// The rounds repeat the same shapes, so the second round's first call must equal the first round's first call.
	calls := clf.texts()
	for i, set := range sets {
		if strings.Join(calls[i], "\x00") != strings.Join(set, "\x00") {
			t.Fatalf("set %d = %q, want %q", i, calls[i], set)
		}
		if strings.Join(calls[i+len(sets)], "\x00") != strings.Join(set, "\x00") {
			t.Fatalf("round 2 set %d differs from round 1", i)
		}
	}
	// Coverage, not just count: one full chunk, a multi-chunk leaf, and a batch with unequal members.
	var sawChunk, sawLong, sawBatch bool
	for _, set := range sets {
		if len(set) > 1 {
			sawBatch = true
		}
		for _, text := range set {
			switch {
			case len(text) >= 30*warmChars:
				sawLong = true
			case len(text) >= warmChars+len(classifierText(core.ChannelEmail, "")):
				sawChunk = true
			}
		}
	}
	if !sawChunk || !sawLong || !sawBatch {
		t.Fatalf("warm-up coverage: chunk=%v long=%v batch=%v", sawChunk, sawLong, sawBatch)
	}
}

// A shape-aware classifier is preferred over the generic sets: it derives the shapes from its own chunker settings, and
// the engine must not sweep them a second time.
func TestWarmPrefersTheClassifierOwnShapes(t *testing.T) {
	fake := &shapeAwareFake{fakeClassifier: &fakeClassifier{}}
	e, err := New(Options{Classifier: fake, Detectors: []string{"classifier"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if fake.warmed != 1 {
		t.Fatalf("Warm called %d times, want once (the classifier owns its own rounds)", fake.warmed)
	}
	if got := fake.callCount(); got != 0 {
		t.Fatalf("the engine ran %d generic Score sweeps; the classifier warmed its own shapes", got)
	}
}

// A warm-up failure stops startup: the engine returns the error rather than letting a broken model reach a request
// (PROXY D14).
func TestWarmFailsOnClassifierError(t *testing.T) {
	boom := errors.New("classifier: inference: session run failed")
	e, err := New(Options{Classifier: &fakeClassifier{err: boom}, Detectors: []string{"classifier"}})
	if err != nil {
		t.Fatal(err)
	}
	err = e.Warm(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("Warm = %v, want the classifier error", err)
	}
}

// A cancelled context stops the sweep, so a shutdown during startup does not wait for every shape.
func TestWarmHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e, err := New(Options{Classifier: &fakeClassifier{}, Detectors: []string{"classifier"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Warm = %v, want context.Canceled", err)
	}
}

// With every detector off there is nothing to warm, and the broker must still start.
func TestWarmIsANoOpWhenDisabled(t *testing.T) {
	clf := &fakeClassifier{}
	e, err := New(Options{Classifier: clf, Detectors: []string{"none"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if got := clf.callCount(); got != 0 {
		t.Fatalf("%d classifier calls with detectors disabled", got)
	}
}

// The disables are per family: with the classifier off but the embedder on, only the embedder path warms.
func TestWarmSkipsTheDisabledClassifier(t *testing.T) {
	clf := &fakeClassifier{}
	emb := &fakeEmbedder{dim: 8}
	e, err := New(Options{Classifier: clf, Embedder: emb, Detectors: []string{"taint"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if got := clf.callCount(); got != 0 {
		t.Fatalf("%d classifier calls although the classifier family is off", got)
	}
	if emb.calls() == 0 {
		t.Fatal("the embedder was not warmed although the taint family is on")
	}
}

// fakeEmbedder counts calls and returns unit vectors.
type fakeEmbedder struct {
	dim   int
	mu    sync.Mutex
	n     int
	texts int
}

func (f *fakeEmbedder) Embed(texts []string) [][]float32 {
	f.mu.Lock()
	f.n++
	f.texts += len(texts)
	f.mu.Unlock()
	out := make([][]float32, len(texts))
	for i := range out {
		v := make([]float32, f.dim)
		v[0] = 1
		out[i] = v
	}
	return out
}

func (f *fakeEmbedder) Dim() int { return f.dim }

func (f *fakeEmbedder) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// The embedding warm-up goes through semanticChunks, so it feeds the windows the response path builds, including the
// stored-window cap, and it runs twice.
func TestWarmCoversEmbedderWindows(t *testing.T) {
	emb := &fakeEmbedder{dim: 8}
	e, err := New(Options{Embedder: emb, SemanticTau: 0.8, Detectors: []string{"taint"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if got, want := emb.calls(), warmRounds*len(embedderWarmSets()); got != want {
		t.Fatalf("%d embedder calls, want %d", got, want)
	}
	if emb.texts == 0 {
		t.Fatal("the embedder was called with no text")
	}
}

// With a trained head loaded, the warm-up runs the head as well: the head multiplies a 256-vector per window, and the
// response path reaches it through headScores, not through Embed directly.
func TestWarmRunsTheHead(t *testing.T) {
	emb := &fakeEmbedder{dim: 4}
	head := &Head{W1: [][]float32{{1, 0, 0, 0}}, B1: []float32{0}, W2: []float32{1}, B2: 0}
	e, err := New(Options{Embedder: emb, Head: head, Detectors: []string{"embedding"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Warm(context.Background()); err != nil {
		t.Fatalf("Warm = %v", err)
	}
	if emb.calls() == 0 {
		t.Fatal("the head path did not reach the embedder")
	}
}

// The generic warm sets must never contain text that trips a detector: a warm-up is a measurement, not a scan.
func TestWarmTextTripsNothing(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{8, 40, warmChars, 32 * warmChars} {
		text := warmText(n)
		if len(text) != n {
			t.Fatalf("warmText(%d) has %d bytes", n, len(text))
		}
		doc := jsontext.Value(`{"content":[{"type":"text","text":` + strconv.Quote(text) + `}]}`)
		res, err := e.Response(context.Background(), doc, Context{ToolNames: map[string]bool{}})
		if err != nil {
			t.Fatalf("Response = %v", err)
		}
		if len(res.Signals) != 0 {
			t.Fatalf("warm text of %d bytes produced signals %+v", n, res.Signals)
		}
	}
}
