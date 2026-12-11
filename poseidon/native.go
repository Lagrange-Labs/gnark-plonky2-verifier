package poseidon

// This is a customized implementation of the Poseidon hash function inside the native field of
// the circuit, i.e. the scalar field of a pairing-friendly curve (BN254 or BLS12-381; see
// instances.go), as opposed to the emulated Goldilocks Poseidon in goldilocks.go.
// This implementation is based on the following implementation:
//
// 		https://github.com/iden3/go-iden3-crypto/blob/master/poseidon/poseidon.go
//
// The input and output are modified to ingest Goldilocks field elements.
//
// The chip is field agnostic: it takes its tables from the instance it was created with. Its
// former BN254-prefixed names remain as deprecated aliases (deprecated.go).

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	gl "github.com/succinctlabs/gnark-plonky2-verifier/goldilocks"
)

// Round numbers and sponge shape of every native instance (BN254 and BLS12-381 alike).
const NATIVE_FULL_ROUNDS int = 8
const NATIVE_PARTIAL_ROUNDS int = 56
const NATIVE_SPONGE_WIDTH int = 4
const NATIVE_SPONGE_RATE int = 3

type NativeChip struct {
	api  frontend.API      `gnark:"-"`
	gl   *gl.Chip          `gnark:"-"`
	inst *poseidonInstance `gnark:"-"`
}

type NativeState = [NATIVE_SPONGE_WIDTH]frontend.Variable
type NativeHashOut = frontend.Variable

// NewBN254Chip returns the Poseidon chip over the BN254 scalar field.
func NewBN254Chip(api frontend.API) *NativeChip {
	return newChip(api, bn254Instance())
}

func newChip(api frontend.API, inst *poseidonInstance) *NativeChip {
	if api.Compiler().Field().Cmp(inst.field) != 0 {
		panic("Gnark compiler not set to " + inst.name + " scalar field")
	}

	return &NativeChip{api: api, gl: gl.New(api), inst: inst}
}

func (c *NativeChip) Poseidon(state NativeState) NativeState {
	state = c.ark(state, 0)
	state = c.fullRounds(state, true)
	state = c.partialRounds(state)
	state = c.fullRounds(state, false)
	return state
}

func (c *NativeChip) HashNoPad(input []gl.Variable) NativeHashOut {
	state := NativeState{
		frontend.Variable(0),
		frontend.Variable(0),
		frontend.Variable(0),
		frontend.Variable(0),
	}

	two_to_32 := new(big.Int).SetInt64(1 << 32)
	two_to_64 := new(big.Int).Mul(two_to_32, two_to_32)

	for i := 0; i < len(input); i += NATIVE_SPONGE_RATE * 3 {
		endI := c.min(len(input), i+NATIVE_SPONGE_RATE*3)
		rateChunk := input[i:endI]
		for j, stateIdx := 0, 0; j < len(rateChunk); j, stateIdx = j+3, stateIdx+1 {
			endJ := c.min(len(rateChunk), j+3)
			bn254Chunk := rateChunk[j:endJ]

			inter := frontend.Variable(0)
			for k := 0; k < len(bn254Chunk); k++ {
				inter = c.api.MulAcc(inter, bn254Chunk[k].Limb, new(big.Int).Exp(two_to_64, big.NewInt(int64(k)), nil))
			}

			state[stateIdx+1] = inter
		}

		state = c.Poseidon(state)
	}

	return NativeHashOut(state[0])
}

func (c *NativeChip) HashOrNoop(input []gl.Variable) NativeHashOut {
	if len(input) <= 3 {
		returnVal := frontend.Variable(0)

		alpha := new(big.Int).SetInt64(1 << 32)
		alpha = new(big.Int).Mul(alpha, alpha)
		for i, inputElement := range input {
			mulFactor := new(big.Int).Exp(alpha, big.NewInt(int64(i)), nil)
			returnVal = c.api.MulAcc(returnVal, inputElement.Limb, mulFactor)
		}

		return NativeHashOut(returnVal)
	} else {
		return c.HashNoPad(input)
	}
}

func (c *NativeChip) TwoToOne(left NativeHashOut, right NativeHashOut) NativeHashOut {
	var inputs NativeState
	inputs[0] = frontend.Variable(0)
	inputs[1] = frontend.Variable(0)
	inputs[2] = left
	inputs[3] = right
	state := c.Poseidon(inputs)
	return state[0]
}

func (c *NativeChip) ToVec(hash NativeHashOut) []gl.Variable {
	bits := c.api.ToBinary(hash)

	returnElements := []gl.Variable{}

	// Split into 7 byte chunks, since 8 byte chunks can result in collisions
	chunkSize := 56
	for i := 0; i < len(bits); i += chunkSize {
		maxIdx := c.min(len(bits), i+chunkSize)
		bitChunk := bits[i:maxIdx]
		returnElements = append(returnElements, gl.NewVariable(c.api.FromBinary(bitChunk...)))
	}

	return returnElements
}

func (c *NativeChip) min(x, y int) int {
	if x < y {
		return x
	}

	return y
}

func (c *NativeChip) fullRounds(state NativeState, isFirst bool) NativeState {
	for i := 0; i < c.inst.fullRounds/2-1; i++ {
		state = c.exp5state(state)
		if isFirst {
			state = c.ark(state, (i+1)*NATIVE_SPONGE_WIDTH)
		} else {
			state = c.ark(state, (c.inst.fullRounds/2+1)*NATIVE_SPONGE_WIDTH+c.inst.partialRounds+i*NATIVE_SPONGE_WIDTH)
		}
		state = c.mix(state, c.inst.mMatrix)
	}

	state = c.exp5state(state)
	if isFirst {
		state = c.ark(state, (c.inst.fullRounds/2)*NATIVE_SPONGE_WIDTH)
		state = c.mix(state, c.inst.pMatrix)
	} else {
		state = c.mix(state, c.inst.mMatrix)
	}

	return state
}

func (c *NativeChip) partialRounds(state NativeState) NativeState {
	for i := 0; i < c.inst.partialRounds; i++ {
		state[0] = c.exp5(state[0])
		state[0] = c.api.Add(state[0], c.inst.cConstants[(c.inst.fullRounds/2+1)*NATIVE_SPONGE_WIDTH+i])

		newState0 := frontend.Variable(0)
		for j := 0; j < NATIVE_SPONGE_WIDTH; j++ {
			newState0 = c.api.MulAcc(newState0, c.inst.sConstants[(NATIVE_SPONGE_WIDTH*2-1)*i+j], state[j])
		}

		for k := 1; k < NATIVE_SPONGE_WIDTH; k++ {
			state[k] = c.api.MulAcc(state[k], state[0], c.inst.sConstants[(NATIVE_SPONGE_WIDTH*2-1)*i+NATIVE_SPONGE_WIDTH+k-1])
		}
		state[0] = newState0
	}

	return state
}

func (c *NativeChip) ark(state NativeState, it int) NativeState {
	var result NativeState

	for i := 0; i < len(state); i++ {
		result[i] = c.api.Add(state[i], c.inst.cConstants[it+i])
	}

	return result
}

func (c *NativeChip) exp5(x frontend.Variable) frontend.Variable {
	x2 := c.api.Mul(x, x)
	x4 := c.api.Mul(x2, x2)
	return c.api.Mul(x4, x)
}

func (c *NativeChip) exp5state(state NativeState) NativeState {
	for i := 0; i < NATIVE_SPONGE_WIDTH; i++ {
		state[i] = c.exp5(state[i])
	}
	return state
}

func (c *NativeChip) mix(state_ NativeState, constantMatrix [][]*big.Int) NativeState {
	var result NativeState

	for i := 0; i < NATIVE_SPONGE_WIDTH; i++ {
		result[i] = frontend.Variable(0)
	}

	for i := 0; i < NATIVE_SPONGE_WIDTH; i++ {
		for j := 0; j < NATIVE_SPONGE_WIDTH; j++ {
			result[i] = c.api.MulAcc(result[i], constantMatrix[j][i], state_[j])
		}
	}

	return result
}
