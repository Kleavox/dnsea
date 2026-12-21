package qr

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func finder(m [][]bool, row, col int) bool {
	for r := range 7 {
		for c := range 7 {
			ring := max(abs(r-3), abs(c-3))
			if m[row+r][col+c] != (ring != 2) {
				return false
			}
		}
	}
	return true
}

const pinned = "2ea2605a57012dcfa44a1288161d0e34e9f9f85c3f6392cffe267f1b1e9fa7ce"

func TestTheSmallestVersionIsChosen(t *testing.T) {
	for _, tc := range []struct {
		size, length int
	}{{21, 17}, {25, 32}, {29, 53}, {33, 78}, {37, 106}, {41, 134}} {
		m, err := Encode(strings.Repeat("a", tc.length))
		if err != nil || len(m) != tc.size || len(m[0]) != tc.size {
			t.Fatalf("%d bytes: got %d, %v", tc.length, len(m), err)
		}
		if !finder(m, 0, 0) || !finder(m, 0, tc.size-7) || !finder(m, tc.size-7, 0) {
			t.Fatalf("%d bytes: finder patterns missing", tc.length)
		}
		if !m[tc.size-8][8] {
			t.Fatalf("%d bytes: no dark module", tc.length)
		}
	}
	if m, _ := Encode(strings.Repeat("a", 18)); len(m) != 25 {
		t.Fatal("18 bytes did not move to version 2")
	}
}

func TestTextTooLongIsRefused(t *testing.T) {
	if _, err := Encode(strings.Repeat("a", 135)); err == nil {
		t.Fatal("135 bytes were encoded")
	}
}

func TestAKnownURIGivesTheMatrixAnIndependentDecoderRead(t *testing.T) {
	m, err := Encode("otpauth://totp/adns:root?algorithm=SHA1&digits=6&issuer=adns&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for _, row := range m {
		for _, dark := range row {
			if dark {
				text.WriteByte('1')
			} else {
				text.WriteByte('0')
			}
		}
		text.WriteByte('\n')
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(text.String()))); got != pinned {
		t.Fatalf("matrix changed: %s", got)
	}
}

func TestTheSVGDrawsEveryDarkModuleWithAQuietZone(t *testing.T) {
	m := [][]bool{{true, false}, {false, true}}
	svg := string(SVG(m))
	for _, part := range []string{`viewBox="0 0 10 10"`, `fill="currentColor"`, "M4 4h1v1h-1z", "M5 5h1v1h-1z"} {
		if !strings.Contains(svg, part) {
			t.Errorf("missing %q in %s", part, svg)
		}
	}
	if strings.Contains(svg, "M5 4") {
		t.Error("a light module was drawn")
	}
}
