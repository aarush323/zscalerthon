//go:build ORT

package classifier

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestWriteParityScores scores ZT_PARITY_IN (JSONL {"sha256","text"}) with the shipped classifier into
// ZT_PARITY_OUT, the reference an external scorer must match (one text per call, as the trainer).
func TestWriteParityScores(t *testing.T) {
	in, out := os.Getenv("ZT_PARITY_IN"), os.Getenv("ZT_PARITY_OUT")
	if in == "" || out == "" {
		t.Skip("ZT_PARITY_IN / ZT_PARITY_OUT not set")
	}
	m := model(t)
	defer m.Close()
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r struct{ SHA256, Text string }
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		p, err := m.Score(context.Background(), []string{r.Text}, core.ChannelOther)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(w, "{\"sha256\":%q,\"p\":%g}\n", r.SHA256, p[0])
	}
}
