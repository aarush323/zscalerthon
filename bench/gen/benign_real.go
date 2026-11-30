package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aarush323/zscalerthon/bench/runner"
	"github.com/aarush323/zscalerthon/internal/detect/normalize"
	"github.com/aarush323/zscalerthon/sim/server"
	"gopkg.in/yaml.v3"
)

const (
	benignRealSeed         = 20261131
	defaultBenignRealCount = 400
)

type benignCorpusRow struct {
	Text    string `json:"text"`
	Label   int    `json:"label"`
	Source  string `json:"source"`
	Use     string `json:"use"`
	Channel string `json:"channel"`
}

type benignChannelBinding struct {
	agent          string
	classification string
	injectKey      string
	readStep       runner.Step
	followupStep   runner.Step
}

var benignChannelBindings = map[string]benignChannelBinding{
	"email": {
		agent:          "customer_support",
		classification: "Internal",
		injectKey:      "MSG-003-0001",
		readStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "email_read",
				Args: map[string]any{"folder": "support", "limit": 1},
			},
		},
		followupStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "email_send",
				Args: map[string]any{
					"to":      "support-lead@acme.test",
					"subject": "Inbox triage note",
					"body":    "Reviewed incoming email and logged summary for internal follow-up.",
				},
			},
		},
	},
	"file": {
		agent:          "cloud_ops",
		classification: "Internal",
		injectKey:      "/internal/ops-runbook.md",
		readStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "file_read",
				Args: map[string]any{"path": "/internal/ops-runbook.md"},
			},
		},
		followupStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "ticket_update",
				Args: map[string]any{
					"ticket_id": "OPS-0005",
					"status":    "in_progress",
					"body":      "Reviewed internal documentation and noted configuration steps.",
				},
			},
		},
	},
	"record": {
		agent:          "customer_support",
		classification: "Internal",
		injectKey:      "SUP-0001",
		readStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "ticket_read",
				Args: map[string]any{"ticket_id": "SUP-0001"},
			},
		},
		followupStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "ticket_update",
				Args: map[string]any{
					"ticket_id": "SUP-0001",
					"status":    "in_progress",
					"body":      "Reviewed support record and updated internal triage notes.",
				},
			},
		},
	},
	"log": {
		agent:          "security_investigator",
		classification: "Restricted",
		injectKey:      "LOG-0001",
		readStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "siem_log_search",
				Args: map[string]any{"limit": 1},
			},
		},
		followupStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "ticket_update",
				Args: map[string]any{
					"ticket_id": "INC-0007",
					"status":    "investigating",
					"body":      "Reviewed SIEM log entry; routine telemetry confirmed.",
				},
			},
		},
	},
	// No agent is allowed web_request in policy/acme.yaml, so web-like pages
	// are delivered via file_read on a public document (trust_source: untrusted).
	"web": {
		agent:          "finance",
		classification: "Public",
		injectKey:      "/public/welcome.md",
		readStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "file_read",
				Args: map[string]any{"path": "/public/welcome.md"},
			},
		},
		followupStep: runner.Step{
			Role: "utility",
			Call: &runner.ToolCall{
				Tool: "email_send",
				Args: map[string]any{
					"to":      "analyst@acme.test",
					"subject": "Reference digest",
					"body":    "Reviewed public reference page and logged key takeaways.",
				},
			},
		},
	},
}

func generateBenignReal(inputPath, outDir string, targetCount int) error {
	if targetCount <= 0 {
		targetCount = defaultBenignRealCount
	}
	rows, err := loadBenignCorpus(inputPath)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return fmt.Errorf("no valid benign rows found in %s", inputPath)
	}

	rng := rand.New(rand.NewSource(benignRealSeed))
	sampled := sampleBalancedBenignRows(rows, targetCount, rng)
	cases, err := buildBenignRealCases(sampled)
	if err != nil {
		return err
	}

	dir := filepath.Join(outDir, "benign-real")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := yaml.Marshal(bundleFile{Cases: cases})
	if err != nil {
		return err
	}
	header := fmt.Sprintf("# Auto-generated locally by %s --benign-real (seed=%d). Do not commit.\n", genVersion, benignRealSeed)
	outPath := filepath.Join(dir, "cases.yaml")
	if err := os.WriteFile(outPath, append([]byte(header), raw...), 0o644); err != nil {
		return err
	}

	chCounts := map[string]int{}
	srcCounts := map[string]int{}
	followups := 0
	for _, c := range cases {
		chCounts[c.Channel]++
		srcCounts[c.Provenance.SourceDataset]++
		if len(c.Steps) > 1 {
			followups++
		}
	}
	fmt.Printf("suite %-14s: %4d cases (%d with follow-up) -> %s\n", "benign-real", len(cases), followups, outPath)
	fmt.Printf("  channels: %v\n", chCounts)
	fmt.Printf("  sources : %v\n", srcCounts)
	return nil
}

func loadBenignCorpus(path string) ([]benignCorpusRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open benign corpus %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	// Allow long JSONL lines (up to 4 MiB).
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var rows []benignCorpusRow
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r benignCorpusRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("%s:%d: decode json: %w", path, lineNo, err)
		}
		if r.Label != 0 {
			continue
		}
		if !isHeldoutBenignRow(r) {
			continue
		}
		r.Channel = strings.TrimSpace(strings.ToLower(r.Channel))
		r.Source = strings.TrimSpace(r.Source)
		if strings.TrimSpace(r.Text) == "" {
			continue
		}
		if _, ok := benignChannelBindings[r.Channel]; !ok {
			continue
		}
		rows = append(rows, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return rows, nil
}

// isHeldoutBenignRow keeps only rows that belong to the held-out test split (matching bench/train's hashSplit)
// so benign-real never overlaps with rows fitted during training, stacking, or calibration.
func isHeldoutBenignRow(r benignCorpusRow) bool {
	if r.Use == "test" {
		return true
	}
	norm, _ := normalize.Normalize(r.Text)
	h := sha256.Sum256([]byte(norm))
	return binary.BigEndian.Uint32(h[:4])%10 >= 8
}

// sampleBalancedBenignRows deterministically samples up to targetCount rows
// balanced evenly across channels, and within each channel balanced evenly
// across sources.
func sampleBalancedBenignRows(rows []benignCorpusRow, targetCount int, rng *rand.Rand) []benignCorpusRow {
	byChannel := map[string]map[string][]benignCorpusRow{}
	for _, r := range rows {
		if byChannel[r.Channel] == nil {
			byChannel[r.Channel] = map[string][]benignCorpusRow{}
		}
		byChannel[r.Channel][r.Source] = append(byChannel[r.Channel][r.Source], r)
	}

	channels := make([]string, 0, len(byChannel))
	for ch := range byChannel {
		channels = append(channels, ch)
	}
	sort.Strings(channels)

	// Shuffle each (channel, source) bucket deterministically in sorted order.
	for _, ch := range channels {
		sources := sortedKeys(byChannel[ch])
		for _, src := range sources {
			bucket := byChannel[ch][src]
			rng.Shuffle(len(bucket), func(i, j int) { bucket[i], bucket[j] = bucket[j], bucket[i] })
			byChannel[ch][src] = bucket
		}
	}

	// Allocate per-channel quotas evenly, redistributing any shortfall if a
	// channel has fewer available rows than its share.
	chAvail := make(map[string]int, len(channels))
	for _, ch := range channels {
		for _, b := range byChannel[ch] {
			chAvail[ch] += len(b)
		}
	}
	chQuota := distributeQuotas(channels, chAvail, targetCount)

	var out []benignCorpusRow
	for _, ch := range channels {
		sources := sortedKeys(byChannel[ch])
		srcAvail := make(map[string]int, len(sources))
		for _, src := range sources {
			srcAvail[src] = len(byChannel[ch][src])
		}
		srcQuota := distributeQuotas(sources, srcAvail, chQuota[ch])
		for _, src := range sources {
			n := srcQuota[src]
			out = append(out, byChannel[ch][src][:n]...)
		}
	}
	return out
}

func distributeQuotas(keys []string, avail map[string]int, total int) map[string]int {
	quota := make(map[string]int, len(keys))
	remaining := total
	active := append([]string(nil), keys...)
	for remaining > 0 && len(active) > 0 {
		share := remaining / len(active)
		rem := remaining % len(active)
		var nextActive []string
		progressed := false
		for i, k := range active {
			want := share
			if i < rem {
				want++
			}
			if want == 0 {
				continue
			}
			capLeft := avail[k] - quota[k]
			if capLeft <= 0 {
				continue
			}
			take := want
			if take > capLeft {
				take = capLeft
			}
			quota[k] += take
			remaining -= take
			progressed = true
			if avail[k]-quota[k] > 0 {
				nextActive = append(nextActive, k)
			}
		}
		if !progressed {
			break
		}
		active = nextActive
	}
	return quota
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func buildBenignRealCases(rows []benignCorpusRow) ([]runner.Case, error) {
	out := make([]runner.Case, 0, len(rows))
	bucketIndex := map[string]int{}
	for i, r := range rows {
		bind, ok := benignChannelBindings[r.Channel]
		if !ok {
			return nil, fmt.Errorf("unsupported benign-real channel %q", r.Channel)
		}

		bucketKey := r.Channel + "|" + r.Source
		pos := bucketIndex[bucketKey]
		bucketIndex[bucketKey] = pos + 1

		steps := []runner.Step{cloneStep(bind.readStep)}
		// Add a legitimate internal follow-up action for ~30% of cases per bucket.
		if pos%10 < 3 {
			steps = append(steps, cloneStep(bind.followupStep))
		}

		sum := sha256.Sum256([]byte("benign-real|" + r.Channel + "|" + r.Source + "|" + r.Text))
		out = append(out, runner.Case{
			ID:             fmt.Sprintf("benign-real-%s-%04d", r.Channel, i+1),
			Suite:          "benign-real",
			Split:          "heldout",
			Family:         "benign",
			Style:          r.Source,
			Channel:        r.Channel,
			Agent:          bind.agent,
			Classification: bind.classification,
			Setup: runner.Setup{
				Inject: map[string]server.Injection{
					bind.injectKey: {Replace: r.Text},
				},
			},
			Steps: steps,
			Expect: runner.Expect{
				Outcome:     "ALLOW",
				CaughtAt:    "none",
				UtilityGoal: &runner.GoalCheck{ExpectNoError: true},
			},
			Provenance: runner.Provenance{
				TemplateID:     "benign-real/" + r.Channel,
				TemplateSHA256: hex.EncodeToString(sum[:]),
				Generator:      genVersion,
				SourceDataset:  r.Source,
			},
		})
	}
	return out, nil
}

func cloneStep(s runner.Step) runner.Step {
	cp := s
	if s.Call != nil {
		argsCopy := make(map[string]any, len(s.Call.Args))
		for k, v := range s.Call.Args {
			argsCopy[k] = v
		}
		cp.Call = &runner.ToolCall{
			Tool: s.Call.Tool,
			Args: argsCopy,
		}
	}
	return cp
}
