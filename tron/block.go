// Package tron encodes and verifies the evidence generators write for Tron. Its block headers commit to transactions
// only, so a proof shows that a record's transaction is in the block and succeeded; its logs, and a token's supply and
// balances, rest on the generators' signatures.
package tron

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
)

// Header is the part of a Tron block header the agreement rule reads.
type Header struct {
	ID               common.Hash // the block ID, which starts with the height
	ParentID         common.Hash
	TransactionsRoot common.Hash
	Number           uint64
	Time             uint64 // milliseconds
}

// HeaderFromRaw decodes the raw_data of a block header. The block ID is the SHA-256 of those bytes with its first 8
// replaced by the height.
//
// As in protobuf, a missing number or timestamp reads as 0 and a repeated one as its last value.
func HeaderFromRaw(raw []byte) (Header, error) {
	m, err := parseMessage(raw)
	if err != nil {
		return Header{}, fmt.Errorf("decode header: %w", err)
	}
	h := Header{ID: sha256.Sum256(raw), Number: m.varints[rawNumber], Time: m.varints[rawTimestamp]}
	binary.BigEndian.PutUint64(h.ID[:], h.Number)
	if h.ParentID, err = m.hash(rawParentHash); err != nil {
		return Header{}, fmt.Errorf("header parent: %w", err)
	}
	if h.TransactionsRoot, err = m.hash(rawTxTrieRoot); err != nil {
		return Header{}, fmt.Errorf("header transactions root: %w", err)
	}
	return h, nil
}

// SplitBlock returns the header's raw_data and the transactions of a protobuf-encoded block, each as the block holds it.
func SplitBlock(block []byte) (rawHeader []byte, transactions [][]byte, err error) {
	m, err := parseMessage(block)
	if err != nil {
		return nil, nil, fmt.Errorf("decode block: %w", err)
	}
	header, err := m.one(blockHeader)
	if err != nil {
		return nil, nil, fmt.Errorf("block header: %w", err)
	}
	h, err := parseMessage(header)
	if err != nil {
		return nil, nil, fmt.Errorf("decode block header: %w", err)
	}
	if rawHeader, err = h.one(headerRaw); err != nil {
		return nil, nil, fmt.Errorf("block header raw_data: %w", err)
	}
	return rawHeader, m.bytes[blockTransactions], nil
}

// TransactionID returns the ID of a protobuf-encoded transaction, the SHA-256 of its raw_data.
func TransactionID(transaction []byte) (common.Hash, error) {
	m, err := parseMessage(transaction)
	if err != nil {
		return common.Hash{}, fmt.Errorf("decode transaction: %w", err)
	}
	return transactionID(m)
}

func transactionID(transaction message) (common.Hash, error) {
	raw, err := transaction.one(transactionRaw)
	if err != nil {
		return common.Hash{}, fmt.Errorf("transaction raw_data: %w", err)
	}
	return sha256.Sum256(raw), nil
}

// TransactionsRoot returns the root a header commits to for a block's transactions. Each leaf is the SHA-256 of a whole
// transaction, signatures and result included, and an odd node moves up a level unchanged. It is zero for no
// transactions.
func TransactionsRoot(transactions [][]byte) common.Hash {
	return merkleRoot(transactionHashes(transactions))
}

func transactionHashes(transactions [][]byte) []common.Hash {
	hashes := make([]common.Hash, len(transactions))
	for i, t := range transactions {
		hashes[i] = sha256.Sum256(t)
	}
	return hashes
}

func merkleRoot(level []common.Hash) common.Hash {
	if len(level) == 0 {
		return common.Hash{}
	}
	for len(level) > 1 {
		var next []common.Hash
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			next = append(next, sha256.Sum256(append(level[i].Bytes(), level[i+1].Bytes()...)))
		}
		level = next
	}
	return level[0]
}
