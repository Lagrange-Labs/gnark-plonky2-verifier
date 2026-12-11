package poseidon

// Former names of the native-field Poseidon chip, from when it only supported BN254. They are
// kept so that code written against them keeps compiling.

// Deprecated: use NativeChip.
type BN254Chip = NativeChip

// Deprecated: use NativeState.
type BN254State = NativeState

// Deprecated: use NativeHashOut.
type BN254HashOut = NativeHashOut

// Deprecated: use NATIVE_FULL_ROUNDS.
const BN254_FULL_ROUNDS = NATIVE_FULL_ROUNDS

// Deprecated: use NATIVE_PARTIAL_ROUNDS.
const BN254_PARTIAL_ROUNDS = NATIVE_PARTIAL_ROUNDS

// Deprecated: use NATIVE_SPONGE_WIDTH.
const BN254_SPONGE_WIDTH = NATIVE_SPONGE_WIDTH

// Deprecated: use NATIVE_SPONGE_RATE.
const BN254_SPONGE_RATE = NATIVE_SPONGE_RATE
