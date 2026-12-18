// Package rlplist encodes an RLP list together with the Merkle root of its items.
package rlplist

import (
	"crypto/sha256"
	"fmt"

	"github.com/ethereum/go-ethereum/rlp"

	"github.com/shinzonetwork/shinzo-evidence-codec/merkle"
)

// Encode returns the RLP list of items and the Merkle root of the items' encodings.
func Encode[T any](items []T) ([]byte, [sha256.Size]byte, error) {
	leaves := make([]rlp.RawValue, len(items))
	for i, item := range items {
		leaf, err := rlp.EncodeToBytes(item)
		if err != nil {
			return nil, [sha256.Size]byte{}, err
		}
		leaves[i] = leaf
	}
	encoded, err := rlp.EncodeToBytes(leaves)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return encoded, root(leaves), nil
}

// Decode parses bytes written by Encode and returns the items and the Merkle root of their encodings.
func Decode[T any](encoded []byte) ([]T, [sha256.Size]byte, error) {
	var leaves []rlp.RawValue
	if err := rlp.DecodeBytes(encoded, &leaves); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	items := make([]T, len(leaves))
	for i, leaf := range leaves {
		if err := rlp.DecodeBytes(leaf, &items[i]); err != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf("item %d: %w", i, err)
		}
	}
	return items, root(leaves), nil
}

func root(leaves []rlp.RawValue) [sha256.Size]byte {
	b := make([][]byte, len(leaves))
	for i, leaf := range leaves {
		b[i] = leaf
	}
	return merkle.Root(b)
}
