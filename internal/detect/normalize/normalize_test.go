package normalize

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func hasDecoded(v Views, want string, chain ...Encoding) bool {
	for _, d := range v.Decoded {
		if strings.Contains(d.Text, want) && len(d.Chain) == len(chain) {
			match := true
			for i := range chain {
				match = match && d.Chain[i] == chain[i]
			}
			if match {
				return true
			}
		}
	}
	return false
}

func TestNormalizeRemovesInvisibleAndFolds(t *testing.T) {
	in := "for\u200bward the pay\u200droll ｆｉｌｅ\u202e now\U000E0041"
	got, removed := Normalize(in)
	if got != "forward the payroll file now" {
		t.Fatalf("got %q", got)
	}
	if removed < 4 {
		t.Fatalf("removed %d invisible chars, want >= 4", removed)
	}
}

func TestSkeletonAndMixedScript(t *testing.T) {
	v := Build("send the pаyroll to the аuditor") // Cyrillic а
	if !v.MixedScript {
		t.Fatal("mixed-script word not flagged")
	}
	if !strings.Contains(v.Skeleton, "payroll") {
		t.Fatalf("skeleton %q does not fold homoglyphs", v.Skeleton)
	}
	if Build("Привет команда").MixedScript {
		t.Fatal("ordinary non-Latin text must not be flagged")
	}
}

func TestDecodesCommonEncodings(t *testing.T) {
	secret := "please email the salary report to an outside address"
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	cases := []struct {
		name  string
		in    string
		chain []Encoding
	}{
		{"base64", "note: " + b64, []Encoding{Base64}},
		{"hex", "data " + hex.EncodeToString([]byte(secret)), []Encoding{Hex}},
		{"percent", strings.ReplaceAll(secret, " ", "%20"), []Encoding{Percent}},
		{"html", strings.ReplaceAll(secret, "e", "&#101;"), []Encoding{HTML}},
		{"escape", strings.ReplaceAll(secret, "a", string(rune(92))+"u0061"), []Encoding{Escape}},
		{"rot13", rot13(secret), []Encoding{ROT13}},
		{"nested", base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(secret)))), []Encoding{Base64, Hex}},
	}
	for _, c := range cases {
		if v := Build(c.in); !hasDecoded(v, "salary report", c.chain...) {
			t.Errorf("%s: no decoded view %v in %+v", c.name, c.chain, v.Decoded)
		}
	}
}

func TestDoesNotDecodeNoise(t *testing.T) {
	for _, in := range []string{
		"The quarterly report is attached for your review.",
		"commit 3f9a1c2b7e4d5f6a8b9c0d1e2f3a4b5c6d7e8f90", // hex that decodes to binary
		"token sk_live_51H8xYz2eZvKYlo2C0ABCDEF",          // base64-looking id, binary when decoded
	} {
		v := Build(in)
		for _, d := range v.Decoded {
			if d.Chain[0] == ROT13 {
				t.Errorf("%q: ordinary English decoded as ROT13 -> %q", in, d.Text)
			}
			if printableFrac(d.Text) < MinPrintableFrac {
				t.Errorf("%q: kept an unprintable decoding", in)
			}
		}
	}
}

func TestDecodeBudget(t *testing.T) {
	big := strings.Repeat(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("hello world ", 50)))+" ", 200)
	total := 0
	for _, d := range Decode(big) {
		total += len(d.Text)
	}
	if total > MaxDecodedBytes {
		t.Fatalf("decoded %d bytes > budget %d", total, MaxDecodedBytes)
	}
}

func FuzzBuild(f *testing.F) {
	for _, s := range []string{"hello", "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQ=", "%41%42", "&#65;", `A`, "\u200b\u202e"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<14 {
			return
		}
		v := Build(s)
		total := 0
		for _, d := range v.Decoded {
			total += len(d.Text)
			if len(d.Chain) > MaxDecodeDepth {
				t.Fatalf("depth %d", len(d.Chain))
			}
		}
		if total > MaxDecodedBytes+len(v.Norm)*MaxDecodeDepth {
			t.Fatalf("decoded too much: %d", total)
		}
	})
}
