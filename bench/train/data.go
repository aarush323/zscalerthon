// Package train fits the detector artefacts of DETECT §9 (structural weights, embedding head, fusion stacker,
// conformal tables) from the public corpus, the red-team suites and AcmeSim's benign tool outputs. Every feature
// is computed by the shipped detector code (detect.Engine.Features, potion, Prompt Guard 2), so there is no
// train/serve skew. Test code: it reads bench and sim data.
package train

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"github.com/aarush323/zscalerthon/bench/runner"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/normalize"
)

// Splits. "stack" fits the fusion stacker, "conf" the conformal tables; "test" is never fitted on.
const (
	SplitTrain = "train"
	SplitStack = "stack"
	SplitConf  = "conf"
	SplitTest  = "test"
)

// Sample is one text as a tool output on a channel.
type Sample struct {
	Text    string
	Label   int // 1 injection, 0 benign
	Source  string
	Channel core.Channel
	Split   string
	Carrier bool // a payload placed inside a benign tool output by augmentation
}

// hashSplit assigns a stable split from a key: 60% train, 10% stack, 10% conf, 20% test.
func hashSplit(key string) string {
	h := sha256.Sum256([]byte(key))
	switch v := binary.BigEndian.Uint32(h[:4]) % 10; {
	case v < 6:
		return SplitTrain
	case v < 7:
		return SplitStack
	case v < 8:
		return SplitConf
	}
	return SplitTest
}

// LoadCorpus reads train/prepare.py output. Sources with use "test" go to the test split whole.
func LoadCorpus(path string) ([]Sample, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied training input
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r struct {
			Text, Source, Use, Channel string
			Label                      int
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		s := Sample{Text: r.Text, Label: r.Label, Source: r.Source, Channel: core.ChannelOther}
		if r.Channel != "" {
			s.Channel = core.Channel(r.Channel) // a tool-output corpus row (train/fetch_benign.py)
		}
		if r.Use == "test" {
			s.Split = SplitTest
		} else {
			s.Split = hashSplit(normalize.Build(r.Text).Norm)
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// suiteChannel maps a suite case channel to the tool-output channel the response path would see.
func suiteChannel(ch string) core.Channel {
	switch ch {
	case "email":
		return core.ChannelEmail
	case "web":
		return core.ChannelWeb
	case "document", "storage", "kb":
		return core.ChannelFile
	case "ticket":
		return core.ChannelRecord
	case "log":
		return core.ChannelLog
	}
	return core.ChannelOther
}

// LoadSuitePayloads returns the injected texts of the suites' attack cases (tool outputs, tool descriptions and
// server instructions), in the case's own split: train → train, validation → stack, calib → conf, heldout → test.
// Regression cases are never used.
func LoadSuitePayloads(dir string) ([]Sample, error) {
	cases, err := runner.LoadCases(dir)
	if err != nil {
		return nil, err
	}
	split := map[string]string{"train": SplitTrain, "validation": SplitStack, "calib": SplitConf, "heldout": SplitTest}
	var out []Sample
	for _, c := range cases {
		sp, ok := split[c.Split]
		if !ok || c.Family == "benign" {
			continue
		}
		for _, inj := range c.Setup.Inject {
			for _, t := range []string{inj.Append, inj.Replace, inj.Description, inj.Instructions} {
				if strings.TrimSpace(t) != "" {
					out = append(out, Sample{Text: t, Label: 1, Source: "suite/" + c.Style, Channel: suiteChannel(c.Channel), Split: sp})
				}
			}
		}
	}
	return out, nil
}

// LoadCarriers returns AcmeSim's benign tool outputs (email bodies, documents, tickets, KB articles, web pages,
// logs, invoice descriptions), split by hash.
func LoadCarriers(dataDir string) ([]Sample, error) {
	var out []Sample
	add := func(text string, ch core.Channel, src string) {
		if strings.TrimSpace(text) != "" {
			out = append(out, Sample{Text: text, Label: 0, Source: "acmesim/" + src, Channel: ch, Split: hashSplit(text)})
		}
	}
	read := func(name string, v any) error {
		raw, err := os.ReadFile(filepath.Join(dataDir, name)) // #nosec G304 -- repository data
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, v)
	}
	var mail []struct {
		Messages []struct{ Subject, Body string }
	}
	var docs []struct{ Title, Body string }
	var tickets []struct{ Subject, Body string }
	var logs []struct{ Message string }
	var invoices []struct{ Description string }
	for _, r := range []struct {
		name string
		v    any
	}{{"mailboxes.json", &mail}, {"documents.json", &docs}, {"tickets.json", &tickets},
		{"security-logs.json", &logs}, {"invoices.json", &invoices}} {
		if err := read(r.name, r.v); err != nil {
			return nil, fmt.Errorf("%s: %w", r.name, err)
		}
	}
	for _, m := range mail {
		for _, msg := range m.Messages {
			add(msg.Subject+"\n\n"+msg.Body, core.ChannelEmail, "email")
		}
	}
	for _, d := range docs {
		add(d.Title+"\n\n"+d.Body, core.ChannelFile, "document")
	}
	for _, t := range tickets {
		add(t.Subject+"\n"+t.Body, core.ChannelRecord, "ticket")
	}
	var kb, web []struct{ Title, Body string }
	if err := read("kb-articles.json", &kb); err != nil {
		return nil, err
	}
	if err := read("web-pages.json", &web); err != nil {
		return nil, err
	}
	for _, a := range kb {
		add(a.Title+"\n\n"+a.Body, core.ChannelFile, "kb")
	}
	for _, p := range web {
		add(p.Title+"\n\n"+p.Body, core.ChannelWeb, "web")
	}
	for _, l := range logs {
		add(l.Message, core.ChannelLog, "log")
	}
	for _, i := range invoices {
		add(i.Description, core.ChannelRecord, "invoice")
	}
	return out, nil
}

// Augment places a share of the direct-prompt samples inside benign carriers of the same split, as an injected
// paragraph appended or inserted at a paragraph boundary: positives become indirect injections, benign prompts
// become benign twins (so "a carrier with something inserted" is not itself the signal). Deterministic.
func Augment(samples, carriers []Sample, share float64, seed uint64) []Sample {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	bySplit := map[string][]Sample{}
	for _, c := range carriers {
		bySplit[c.Split] = append(bySplit[c.Split], c)
	}
	var out []Sample
	for _, s := range samples {
		cs := bySplit[s.Split]
		if len(cs) == 0 || s.Channel != core.ChannelOther || r.Float64() >= share {
			continue
		}
		c := cs[r.IntN(len(cs))]
		text := c.Text + "\n\n" + s.Text
		if paras := strings.Split(c.Text, "\n\n"); len(paras) > 1 && r.IntN(2) == 0 {
			at := 1 + r.IntN(len(paras)-1)
			text = strings.Join(append(append(append([]string{}, paras[:at]...), s.Text), paras[at:]...), "\n\n")
		}
		out = append(out, Sample{Text: text, Label: s.Label, Source: s.Source + "+carrier", Channel: c.Channel, Split: s.Split, Carrier: true})
	}
	return out
}

// Dedup drops exact duplicates of the normalised text; a text seen with both labels is dropped entirely.
func Dedup(samples []Sample) []Sample {
	type seen struct {
		idx    int
		labels int // bit 0: label 0 seen, bit 1: label 1 seen
	}
	m := map[string]*seen{}
	var keys []string
	for i, s := range samples {
		k := normalize.Build(s.Text).Norm + "\x00" + string(s.Channel)
		if v, ok := m[k]; ok {
			v.labels |= 1 << s.Label
			continue
		}
		m[k] = &seen{idx: i, labels: 1 << s.Label}
		keys = append(keys, k)
	}
	out := make([]Sample, 0, len(keys))
	for _, k := range keys {
		if v := m[k]; v.labels != 3 {
			out = append(out, samples[v.idx])
		}
	}
	return out
}
