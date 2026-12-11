package ue

import (
	"fmt"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

// PtiGenerator allocates procedure transaction identities (PTI) for
// UE-requested 5GSM procedures. A PTI only has to be unique among the
// procedures that are ongoing for the same UE, so each UE owns one generator.
//
// Allocation rotates from the last allocated value instead of always
// restarting from the lowest free one, so a PTI that was just released is not
// reused right away and a late response for the previous procedure cannot be
// mistaken for a response to the new one.
type PtiGenerator struct {
	usedPtis map[uint8]struct{}
	lastPti  uint8
	mtx      sync.Mutex
}

func NewPtiGenerator() *PtiGenerator {
	return &PtiGenerator{
		usedPtis: make(map[uint8]struct{}),
		lastPti:  constant.PTI_UE_MAX,
	}
}

func (g *PtiGenerator) AllocatePti() (uint8, error) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	poolSize := int(constant.PTI_UE_MAX-constant.PTI_UE_MIN) + 1
	pti := g.lastPti
	for range poolSize {
		if pti >= constant.PTI_UE_MAX {
			pti = constant.PTI_UE_MIN
		} else {
			pti++
		}

		if _, exists := g.usedPtis[pti]; !exists {
			g.usedPtis[pti] = struct{}{}
			g.lastPti = pti
			return pti, nil
		}
	}

	return 0, fmt.Errorf("pti pool exhausted")
}

func (g *PtiGenerator) ReleasePti(pti uint8) error {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	if _, exists := g.usedPtis[pti]; !exists {
		return fmt.Errorf("attempting to release pti %d that is not allocated", pti)
	}
	delete(g.usedPtis, pti)
	return nil
}
