package goldilocks

import (
	"runtime"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type chipCacheCircuit struct {
	X frontend.Variable

	sameChip bool `gnark:"-"`
}

func (c *chipCacheCircuit) Define(api frontend.API) error {
	chip := New(api)
	c.sameChip = chip == New(api)
	chip.RangeCheck(NewVariable(c.X))
	return nil
}

// A circuit gets a single chip, which must not outlive the compiled constraint system: the
// Groth16 setup compiles a ~12 GiB one, kept for good by a package-level cache.
func TestChipCacheIsPerCircuit(t *testing.T) {
	// As in the Groth16 setup (gnark-utils).
	t.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")
	circuit := chipCacheCircuit{}
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		t.Fatal(err)
	}
	if !circuit.sameChip {
		t.Fatal("New returned different chips for the same circuit")
	}

	collected := make(chan struct{})
	runtime.SetFinalizer(cs, func(any) { close(collected) })
	cs = nil

	for i := 0; i < 10; i++ {
		runtime.GC()
		select {
		case <-collected:
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("the compiled constraint system is still referenced after compilation")
}
