// Package solana encodes the evidence generators write for Solana and decodes token-program instructions. A node's
// getBlock answer carries none of the block's entries, and the token balances and inner instructions a record holds
// are results of running the transactions, which no block hash commits to. So the header and the records rest on the
// generators' signatures.
package solana

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

// Header is the part of a Solana block the agreement rule reads. A block has no header bytes of its own, so a
// statement's header hash commits to EncodeHeader's encoding of these fields.
type Header struct {
	Slot       uint64
	ParentSlot uint64      // below Slot-1 when the slots between them were skipped
	Hash       common.Hash // the blockhash
	ParentHash common.Hash
	Time       uint64 // seconds
}

// EncodeHeader returns the RLP encoding of h.
func EncodeHeader(h Header) ([]byte, error) {
	return rlp.EncodeToBytes(h)
}

// HeaderFromRaw decodes bytes written by EncodeHeader.
func HeaderFromRaw(raw []byte) (Header, error) {
	var h Header
	if err := rlp.DecodeBytes(raw, &h); err != nil {
		return Header{}, fmt.Errorf("decode header: %w", err)
	}
	return h, nil
}
