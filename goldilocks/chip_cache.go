package goldilocks

// The cache of chips used by New, which returns a single chip per circuit.
//
// The chip is cached in the builder's key-value store, as gnark's rangecheck does, so that it
// lives as long as the builder. A package-level map keyed by the API would keep the builder,
// and thus the compiled constraint system it returns, alive for the rest of the process.
//
// This lives in its own file on purpose: gnark records the source lines of base.go in the
// debug info of compiled constraint systems, so moving its code changes r1cs.bin.

import "github.com/consensys/gnark/frontend"

// keyValueStore is implemented by gnark's circuit builders and test engine (gnark's
// internal/kvstore.Store), to share singletons while building a circuit.
type keyValueStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) (value any)
}

// chipKey is the key of the circuit's Chip in its builder's key-value store.
type chipKey struct{}

// fallbackChips caches the chips of APIs whose compiler has no key-value store. It keeps
// those APIs alive for good, so the key-value store is preferred.
var fallbackChips = make(map[frontend.API]*Chip)

// cachedChip returns the chip cached for the circuit built with `api`, or nil. The caller
// must hold `mutex`.
func cachedChip(api frontend.API) *Chip {
	if kv, ok := api.Compiler().(keyValueStore); ok {
		chip, _ := kv.GetKeyValue(chipKey{}).(*Chip)
		return chip
	}
	return fallbackChips[api]
}

// cacheChip caches `chip` for the circuit built with `api`. The caller must hold `mutex`.
func cacheChip(api frontend.API, chip *Chip) {
	if kv, ok := api.Compiler().(keyValueStore); ok {
		kv.SetKeyValue(chipKey{}, chip)
		return
	}
	fallbackChips[api] = chip
}
