package train

import (
	"math"
	"math/rand/v2"
	"sort"
)

// LogReg is an L2-regularised, class-balanced logistic regression fitted by full-batch gradient descent with a
// decaying step (small dense problems: ≤ 15 features).
func LogReg(x [][]float64, y []int, l2 float64, iters int) (bias float64, w []float64) {
	return LogRegConstrained(x, y, l2, iters, nil)
}

// LogRegConstrained is LogReg with optional per-feature sign constraints: sign[j] > 0 enforces w[j] >= 0,
// sign[j] < 0 enforces w[j] <= 0, and 0 leaves w[j] unconstrained. Used for structural feature weights so
// corpus confounding cannot invert attack signals (e.g. ExfilDir or SwitchMarker) into negative weights.
func LogRegConstrained(x [][]float64, y []int, l2 float64, iters int, sign []int) (bias float64, w []float64) {
	d := len(x[0])
	w = make([]float64, d)
	pos := 0
	for _, v := range y {
		pos += v
	}
	wPos, wNeg := float64(len(y))/(2*float64(max(pos, 1))), float64(len(y))/(2*float64(max(len(y)-pos, 1)))
	g := make([]float64, d)
	for it := range iters {
		gb := 0.0
		clear(g)
		for i, xi := range x {
			z := bias
			for j, v := range xi {
				z += w[j] * v
			}
			cw := wNeg
			if y[i] == 1 {
				cw = wPos
			}
			e := cw * (sigmoid(z) - float64(y[i]))
			gb += e
			for j, v := range xi {
				g[j] += e * v
			}
		}
		n := float64(len(x))
		lr := 1.0 / (1 + float64(it)/200)
		bias -= lr * gb / n
		for j := range w {
			w[j] -= lr * (g[j]/n + l2*w[j])
			if j < len(sign) {
				if sign[j] > 0 && w[j] < 0 {
					w[j] = 0
				} else if sign[j] < 0 && w[j] > 0 {
					w[j] = 0
				}
			}
		}
	}
	return bias, w
}

// MLP is the 256 → H → 1 embedding head (ReLU, sigmoid), trained with Adam on class-balanced log loss.
type MLP struct {
	W1 [][]float32
	B1 []float32
	W2 []float32
	B2 float32
}

// Forward returns the probability and the hidden activations.
func (m *MLP) Forward(v []float32, h []float32) float64 {
	z := float64(m.B2)
	for j, row := range m.W1 {
		a := m.B1[j]
		for i, w := range row {
			a += w * v[i]
		}
		if a < 0 {
			a = 0
		}
		h[j] = a
		z += float64(m.W2[j] * a)
	}
	return sigmoid(z)
}

// HeadExample is one window vector with its bag (the text it came from) for multiple-instance training.
type HeadExample struct {
	Vec   []float32
	Label int
	Bag   int
}

// TrainHead fits the head. Positive texts with several windows are bags: after warmup epochs only each positive
// bag's highest-scoring window is a positive example (the injection is in one window, not all), while every window
// of a benign text stays a negative.
func TrainHead(ex []HeadExample, dim, hidden, epochs, warmup int, seed uint64) *MLP {
	r := rand.New(rand.NewPCG(seed, seed+1))
	m := &MLP{W1: make([][]float32, hidden), B1: make([]float32, hidden), W2: make([]float32, hidden)}
	s1 := float32(math.Sqrt(2.0 / float64(dim)))
	for j := range m.W1 {
		m.W1[j] = make([]float32, dim)
		for i := range m.W1[j] {
			m.W1[j][i] = float32(r.NormFloat64()) * s1
		}
		m.W2[j] = float32(r.NormFloat64()) * float32(math.Sqrt(1.0/float64(hidden)))
	}
	// Adam state
	type adam struct{ m, v []float32 }
	newA := func(n int) adam { return adam{make([]float32, n), make([]float32, n)} }
	aW1 := make([]adam, hidden)
	for j := range aW1 {
		aW1[j] = newA(dim)
	}
	aB1, aW2, aB2 := newA(hidden), newA(hidden), newA(1)
	const lr, b1, b2, eps, wd = 1e-3, 0.9, 0.999, 1e-8, 1e-4
	step := 0
	upd := func(p []float32, g []float32, a adam) {
		c1 := 1 - math.Pow(b1, float64(step))
		c2 := 1 - math.Pow(b2, float64(step))
		for i := range p {
			a.m[i] = b1*a.m[i] + (1-b1)*g[i]
			a.v[i] = b2*a.v[i] + (1-b2)*g[i]*g[i]
			mh := float64(a.m[i]) / c1
			vh := float64(a.v[i]) / c2
			p[i] -= float32(lr * (mh/(math.Sqrt(vh)+eps) + wd*float64(p[i])))
		}
	}
	h := make([]float32, hidden)
	gW1 := make([][]float32, hidden)
	for j := range gW1 {
		gW1[j] = make([]float32, dim)
	}
	gB1, gW2, gB2 := make([]float32, hidden), make([]float32, hidden), make([]float32, 1)
	const batch = 128
	for ep := range epochs {
		active := ex
		if ep >= warmup {
			active = milSelect(m, ex, hidden)
		}
		pos := 0
		for _, e := range active {
			pos += e.Label
		}
		wPos, wNeg := float64(len(active))/(2*float64(max(pos, 1))), float64(len(active))/(2*float64(max(len(active)-pos, 1)))
		order := r.Perm(len(active))
		for start := 0; start < len(order); start += batch {
			end := min(start+batch, len(order))
			for j := range gW1 {
				clear(gW1[j])
			}
			clear(gB1)
			clear(gW2)
			gB2[0] = 0
			for _, k := range order[start:end] {
				e := active[k]
				p := m.Forward(e.Vec, h)
				cw := wNeg
				if e.Label == 1 {
					cw = wPos
				}
				dz := float32(cw * (p - float64(e.Label)))
				gB2[0] += dz
				for j := range h {
					gW2[j] += dz * h[j]
					if h[j] > 0 {
						dh := dz * m.W2[j]
						gB1[j] += dh
						row := gW1[j]
						for i, v := range e.Vec {
							row[i] += dh * v
						}
					}
				}
			}
			inv := 1 / float32(end-start)
			for j := range gW1 {
				for i := range gW1[j] {
					gW1[j][i] *= inv
				}
				gB1[j] *= inv
				gW2[j] *= inv
			}
			gB2[0] *= inv
			step++
			for j := range m.W1 {
				upd(m.W1[j], gW1[j], aW1[j])
			}
			upd(m.B1, gB1, aB1)
			upd(m.W2, gW2, aW2)
			b := []float32{m.B2}
			upd(b, gB2, aB2)
			m.B2 = b[0]
		}
	}
	return m
}

// milSelect keeps every negative window and, per positive bag, its highest-scoring window.
func milSelect(m *MLP, ex []HeadExample, hidden int) []HeadExample {
	h := make([]float32, hidden)
	best := map[int]int{}
	bestP := map[int]float64{}
	var out []HeadExample
	for i, e := range ex {
		if e.Label == 0 {
			out = append(out, e)
			continue
		}
		if p := m.Forward(e.Vec, h); p > bestP[e.Bag] || best[e.Bag] == 0 && bestP[e.Bag] == 0 {
			best[e.Bag], bestP[e.Bag] = i+1, p
		}
	}
	for _, i := range best {
		out = append(out, ex[i-1])
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Bag < out[b].Bag })
	return out
}

func sigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

func logit(p float64) float64 {
	p = min(max(p, 1e-4), 1-1e-4)
	return math.Log(p / (1 - p))
}

// Metrics of one score on a labelled set.
type Metrics struct {
	N, Pos      int
	AUC         float64
	TPRat1FPR   float64
	TPRat01FPR  float64
	FPRat       map[string]float64 // FPR at the decide thresholds (monitor 0.20, step-up 0.55, block 0.85)
	TPRat       map[string]float64
	ThresholdAt float64 // the score threshold giving 1% FPR
}

// Evaluate computes AUC (Mann-Whitney), TPR at 1% and 0.1% FPR and rates at the decide thresholds.
func Evaluate(scores []float64, labels []int) Metrics {
	type sl struct {
		s float64
		l int
	}
	v := make([]sl, len(scores))
	m := Metrics{N: len(scores), FPRat: map[string]float64{}, TPRat: map[string]float64{}}
	var negs []float64
	for i := range scores {
		v[i] = sl{scores[i], labels[i]}
		m.Pos += labels[i]
		if labels[i] == 0 {
			negs = append(negs, scores[i])
		}
	}
	neg := m.N - m.Pos
	if m.Pos == 0 || neg == 0 {
		return m
	}
	sort.Slice(v, func(a, b int) bool { return v[a].s < v[b].s })
	// AUC with ties averaged
	rankSum := 0.0
	for i := 0; i < len(v); {
		j := i
		for j < len(v) && v[j].s == v[i].s {
			j++
		}
		r := float64(i+j+1) / 2
		for k := i; k < j; k++ {
			if v[k].l == 1 {
				rankSum += r
			}
		}
		i = j
	}
	m.AUC = (rankSum - float64(m.Pos*(m.Pos+1))/2) / float64(m.Pos*neg)
	sort.Float64s(negs)
	tprAt := func(fpr float64) (float64, float64) {
		k := int(math.Floor(fpr * float64(neg)))        // allowed false positives
		t := math.Nextafter(negs[neg-1-k], math.Inf(1)) // strictly above the (k+1)-th highest negative
		tp := 0
		for i := range scores {
			if labels[i] == 1 && scores[i] >= t {
				tp++
			}
		}
		return float64(tp) / float64(m.Pos), t
	}
	m.TPRat1FPR, m.ThresholdAt = tprAt(0.01)
	m.TPRat01FPR, _ = tprAt(0.001)
	for name, t := range map[string]float64{"monitor": 0.20, "step_up": 0.55, "block": 0.85, "resp_monitor": 0.50, "quarantine": 0.80} {
		fp, tp := 0, 0
		for i := range scores {
			if scores[i] >= t {
				if labels[i] == 1 {
					tp++
				} else {
					fp++
				}
			}
		}
		m.FPRat[name] = float64(fp) / float64(neg)
		m.TPRat[name] = float64(tp) / float64(m.Pos)
	}
	return m
}
