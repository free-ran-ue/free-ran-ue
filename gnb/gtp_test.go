package gnb

import (
	"bytes"
	"testing"
)

func TestTeidGeneratorAllocateAndRelease(t *testing.T) {
	g := NewTeidGenerator()

	teid, err := g.AllocateTeid()
	if err != nil {
		t.Fatalf("unexpected error allocating teid: %v", err)
	}
	if want := []byte{0x00, 0x00, 0x00, 0x01}; !bytes.Equal(teid, want) {
		t.Fatalf("unexpected first teid: got %x, want %x", teid, want)
	}

	if err := g.ReleaseTeid(teid); err != nil {
		t.Fatalf("unexpected error releasing teid: %v", err)
	}
	if err := g.ReleaseTeid(teid); err == nil {
		t.Fatalf("expected error releasing teid twice")
	}
}

func TestTeidGeneratorReleaseEmptyTeid(t *testing.T) {
	g := NewTeidGenerator()

	if err := g.ReleaseTeid(nil); err != nil {
		t.Fatalf("unexpected error releasing empty teid: %v", err)
	}
}

func TestTeidGeneratorReleaseInvalidLength(t *testing.T) {
	g := NewTeidGenerator()

	if err := g.ReleaseTeid([]byte{0x00, 0x01}); err == nil {
		t.Fatalf("expected error releasing teid with invalid length")
	}
}
