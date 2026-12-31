package solana

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/shinzonetwork/shinzo-evidence-codec/internal/rlplist"
)

// Errors returned by the record functions.
var (
	ErrUnsorted    = errors.New("indices, account addresses or instruction positions out of order or repeated")
	ErrEmptyRecord = errors.New("record has no accounts or instructions")
)

// Record is a transaction that succeeded and either lists a token account of the mint in its pre- or post-transaction
// token balances, or runs an SPL Token program instruction that names the mint or one of those accounts.
type Record struct {
	Index        uint64   // the transaction's position in the block
	Signature    [64]byte // the transaction's first signature, which identifies it
	Accounts     []Account
	Instructions []Instruction
}

// Account is a token account of the mint in the transaction's token balances. An account the transaction opens has
// Before 0, and one it closes has After 0. Owner is the account's owner after the transaction, or before it for an
// account it closes.
type Account struct {
	Address [32]byte
	Owner   [32]byte
	Before  uint64
	After   uint64
}

// Instruction is a token-program instruction that names the mint or one of the record's accounts. Its accounts are in
// the order it lists them, with the ones loaded from lookup tables resolved.
type Instruction struct {
	Outer    uint64 // the position of the top-level instruction in the transaction
	Inner    uint64 // 0 for the top-level instruction, k for the k-th instruction invoked while it ran
	Accounts [][32]byte
	Data     []byte
}

// EncodeRecords returns the RLP list of records and the Merkle root of the records' encodings. Records must be in
// ascending index order, each with its accounts in ascending address order and its instructions in the order they ran.
func EncodeRecords(records []Record) ([]byte, [sha256.Size]byte, error) {
	if err := checkRecords(records); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return rlplist.Encode(records)
}

// DecodeRecords parses bytes written by EncodeRecords and returns the records and the Merkle root of their encodings.
func DecodeRecords(encoded []byte) ([]Record, [sha256.Size]byte, error) {
	records, root, err := rlplist.Decode[Record](encoded)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if err := checkRecords(records); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return records, root, nil
}

func checkRecords(records []Record) error {
	for i, r := range records {
		if i > 0 && r.Index <= records[i-1].Index {
			return fmt.Errorf("index %d: %w", r.Index, ErrUnsorted)
		}
		if len(r.Accounts) == 0 && len(r.Instructions) == 0 {
			return fmt.Errorf("index %d: %w", r.Index, ErrEmptyRecord)
		}
		for j := 1; j < len(r.Accounts); j++ {
			if bytes.Compare(r.Accounts[j].Address[:], r.Accounts[j-1].Address[:]) <= 0 {
				return fmt.Errorf("index %d account %d: %w", r.Index, j, ErrUnsorted)
			}
		}
		for j := 1; j < len(r.Instructions); j++ {
			a, b := r.Instructions[j-1], r.Instructions[j]
			if cmp.Or(cmp.Compare(b.Outer, a.Outer), cmp.Compare(b.Inner, a.Inner)) <= 0 {
				return fmt.Errorf("index %d instruction %d.%d: %w", r.Index, b.Outer, b.Inner, ErrUnsorted)
			}
		}
	}
	return nil
}
