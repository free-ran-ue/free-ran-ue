package ue

import (
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

func TestPtiGeneratorAllocateInRange(t *testing.T) {
	g := NewPtiGenerator()

	seen := make(map[uint8]bool)
	for range int(constant.PTI_UE_MAX-constant.PTI_UE_MIN) + 1 {
		pti, err := g.AllocatePti()
		if err != nil {
			t.Fatalf("unexpected error allocating pti: %v", err)
		}
		if pti < constant.PTI_UE_MIN || pti > constant.PTI_UE_MAX {
			t.Fatalf("pti %#x out of UE-allocated range", pti)
		}
		if seen[pti] {
			t.Fatalf("pti %#x allocated twice", pti)
		}
		seen[pti] = true
	}

	if _, err := g.AllocatePti(); err == nil {
		t.Fatalf("expected pool exhausted error")
	}
}

func TestPtiGeneratorFirstPti(t *testing.T) {
	g := NewPtiGenerator()

	pti, err := g.AllocatePti()
	if err != nil {
		t.Fatalf("unexpected error allocating pti: %v", err)
	}
	if pti != constant.PTI_UE_MIN {
		t.Fatalf("unexpected first pti: got %#x, want %#x", pti, constant.PTI_UE_MIN)
	}
}

func TestPtiGeneratorDoesNotReuseReleasedPtiImmediately(t *testing.T) {
	g := NewPtiGenerator()

	first, err := g.AllocatePti()
	if err != nil {
		t.Fatalf("unexpected error allocating pti: %v", err)
	}
	if err := g.ReleasePti(first); err != nil {
		t.Fatalf("unexpected error releasing pti: %v", err)
	}

	second, err := g.AllocatePti()
	if err != nil {
		t.Fatalf("unexpected error allocating pti: %v", err)
	}
	if second == first {
		t.Fatalf("released pti %#x reused immediately", first)
	}
}

func TestPtiGeneratorWrapAround(t *testing.T) {
	g := NewPtiGenerator()

	var last uint8
	for range int(constant.PTI_UE_MAX-constant.PTI_UE_MIN) + 1 {
		pti, err := g.AllocatePti()
		if err != nil {
			t.Fatalf("unexpected error allocating pti: %v", err)
		}
		last = pti
	}
	if last != constant.PTI_UE_MAX {
		t.Fatalf("unexpected last pti: got %#x, want %#x", last, constant.PTI_UE_MAX)
	}

	if err := g.ReleasePti(constant.PTI_UE_MIN); err != nil {
		t.Fatalf("unexpected error releasing pti: %v", err)
	}

	pti, err := g.AllocatePti()
	if err != nil {
		t.Fatalf("unexpected error allocating pti: %v", err)
	}
	if pti != constant.PTI_UE_MIN {
		t.Fatalf("unexpected pti after wrap around: got %#x, want %#x", pti, constant.PTI_UE_MIN)
	}
}

func TestPtiGeneratorReleaseNotAllocated(t *testing.T) {
	g := NewPtiGenerator()

	if err := g.ReleasePti(constant.PTI_UE_MIN); err == nil {
		t.Fatalf("expected error releasing pti that is not allocated")
	}
}
