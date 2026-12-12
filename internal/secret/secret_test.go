package secret

import (
	"bytes"
	"testing"
)

func TestBox(t *testing.T) {
	for _, s := range []string{"x", "0.AAAA-refresh-token-of-odd-length-123", string(make([]byte, 32))} {
		b, err := New([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		got, err := b.Open()
		if err != nil || string(got) != s {
			t.Fatalf("Open = %q, %v; want %q", got, err, s)
		}
		// Opening twice works: Open decrypts a copy.
		again, _ := b.Open()
		if !bytes.Equal(again, got) {
			t.Error("second Open differs")
		}
		b.Destroy()
		if got, _ := b.Open(); got != nil {
			t.Errorf("Open after Destroy = %q", got)
		}
	}
}

func TestEmptyBox(t *testing.T) {
	var b Box
	if got, err := b.Open(); got != nil || err != nil {
		t.Errorf("zero Box: %q, %v", got, err)
	}
}
