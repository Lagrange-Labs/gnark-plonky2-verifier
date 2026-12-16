package verifier_test

// End-to-end check of the Groth16 wrapper layer per field: plonky2x wraps a small circuit with
// the field's wrapper parameters (Groth16WrapperParameters / Groth16Bls12381WrapperParameters,
// see succinctx plonky2x/core/src/backend/wrapper/wrap.rs `wrap_small_circuit`), and the
// plonky2 verifier circuit here must accept that proof when compiled over the same field.
//
// Regenerate the fixtures with:
//
//	WRAPPED_PROOF_OUT_DIR=$PWD/testdata cargo test --release -p plonky2x --lib \
//	    backend::wrapper::wrap::tests::wrap_ -- --test-threads 1

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"
	"github.com/succinctlabs/gnark-plonky2-verifier/types"
	"github.com/succinctlabs/gnark-plonky2-verifier/variables"
	"github.com/succinctlabs/gnark-plonky2-verifier/verifier"
)

type wrappedFixture struct {
	dir   string
	field *big.Int
}

var wrappedFixtures = map[string]wrappedFixture{
	"bn254":    {"../testdata/wrapped_bn254", ecc.BN254.ScalarField()},
	"bls12381": {"../testdata/wrapped_bls12381", ecc.BLS12_381.ScalarField()},
}

// loadWrapped builds verifier circuit and witness for a fixture; tamper may edit the raw proof.
func loadWrapped(fx wrappedFixture, tamper func(*types.ProofWithPublicInputsRaw)) (verifier.ExampleVerifierCircuit, verifier.ExampleVerifierCircuit) {
	commonCircuitData := types.ReadCommonCircuitData(fx.dir + "/common_circuit_data.json")
	raw := types.ReadProofWithPublicInputs(fx.dir + "/proof_with_public_inputs.json")
	if tamper != nil {
		tamper(&raw)
	}
	proofWithPis := variables.DeserializeProofWithPublicInputs(raw)
	verifierOnlyCircuitData := variables.DeserializeVerifierOnlyCircuitData(
		types.ReadVerifierOnlyCircuitData(fx.dir + "/verifier_only_circuit_data.json"))

	c := verifier.ExampleVerifierCircuit{
		Proof:                   proofWithPis.Proof,
		PublicInputs:            proofWithPis.PublicInputs,
		VerifierOnlyCircuitData: verifierOnlyCircuitData,
		CommonCircuitData:       commonCircuitData,
	}
	return c, c
}

func TestWrappedProofVerifies(t *testing.T) {
	for name, fx := range wrappedFixtures {
		t.Run(name, func(t *testing.T) {
			circuit, witness := loadWrapped(fx, nil)
			if err := test.IsSolved(&circuit, &witness, fx.field); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A BLS12-381-hashed proof must not verify in a circuit compiled over BN254 (which selects
// the BN254 Poseidon chip): the curve choice has to be consistent end to end.
func TestWrappedProofRejectsWrongField(t *testing.T) {
	fx := wrappedFixtures["bls12381"]
	circuit, witness := loadWrapped(fx, nil)
	err := test.IsSolved(&circuit, &witness, ecc.BN254.ScalarField())
	if err == nil {
		t.Fatal("BLS12-381 wrapped proof verified over the BN254 field")
	}
	t.Logf("rejected as expected: %.300s", err)
}

// Changing one Merkle cap hash must break verification.
func TestWrappedProofRejectsTamperedCap(t *testing.T) {
	fx := wrappedFixtures["bls12381"]
	circuit, witness := loadWrapped(fx, func(raw *types.ProofWithPublicInputsRaw) {
		h, _ := new(big.Int).SetString(raw.Proof.WiresCap[0], 10)
		raw.Proof.WiresCap[0] = h.Add(h, big.NewInt(1)).String()
	})
	err := test.IsSolved(&circuit, &witness, fx.field)
	if err == nil {
		t.Fatal("tampered BLS12-381 wrapped proof verified")
	}
	t.Logf("rejected as expected: %.300s", err)
}
