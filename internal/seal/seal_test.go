package seal

import (
	"bytes"
	"testing"
)

func box(t *testing.T, label string) *Box {
	t.Helper()
	b, err := New(Derive(bytes.Repeat([]byte{7}, 32), label))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealedTextOpensWithTheSameKeyAndExtra(t *testing.T) {
	b := box(t, "state")
	sealed := b.Seal([]byte("hello"), []byte("v1"))
	plain, err := b.Open(sealed, []byte("v1"))
	if err != nil || string(plain) != "hello" {
		t.Fatalf("got %q, %v", plain, err)
	}
}

func TestSealingTwiceGivesDifferentBytes(t *testing.T) {
	b := box(t, "state")
	if bytes.Equal(b.Seal([]byte("same"), nil), b.Seal([]byte("same"), nil)) {
		t.Fatal("two seals of one text are equal")
	}
}

func TestTamperedWrongKeyWrongExtraAndShortInputAreRefused(t *testing.T) {
	b := box(t, "state")
	sealed := b.Seal([]byte("hello"), []byte("v1"))
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	cases := map[string]func() ([]byte, error){
		"tampered":    func() ([]byte, error) { return b.Open(tampered, []byte("v1")) },
		"other key":   func() ([]byte, error) { return box(t, "cookie").Open(sealed, []byte("v1")) },
		"other extra": func() ([]byte, error) { return b.Open(sealed, []byte("v2")) },
		"short":       func() ([]byte, error) { return b.Open(sealed[:5], []byte("v1")) },
	}
	for name, open := range cases {
		if _, err := open(); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestDeriveSeparatesLabels(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	if bytes.Equal(Derive(key, "a"), Derive(key, "b")) || len(Derive(key, "a")) != 32 {
		t.Fatal("labels do not separate keys")
	}
}
