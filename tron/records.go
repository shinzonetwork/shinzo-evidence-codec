package tron

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/shinzonetwork/shinzo-evidence-codec/internal/rlplist"
)

// Errors returned by the record and proof functions.
var (
	ErrUnsorted        = errors.New("indices or log positions out of order or repeated")
	ErrNoLogs          = errors.New("record has no logs")
	ErrIndexOutOfRange = errors.New("index past the last transaction in the block")
	ErrProof           = errors.New("proof is malformed or does not rebuild the transactions root")
	ErrMismatch        = errors.New("record is not the transaction at its index")
	ErrFailed          = errors.New("transaction did not succeed")
)

// Record is a transaction that emitted logs from a token: its position in the block, its ID, and those logs.
type Record struct {
	Index uint64
	ID    common.Hash
	Logs  []Log
}

// Log is a log from the record's token. Position counts every log of the transaction, whatever its contract.
type Log struct {
	Position uint64
	Topics   []common.Hash
	Data     []byte
}

// blockProof is the RLP form of a proof: the SHA-256 of every transaction in the block, and the records' transactions.
type blockProof struct {
	Hashes       []common.Hash
	Transactions [][]byte
}

// EncodeRecords returns the RLP list of records and the Merkle root of the records' encodings. Records must be in
// ascending index order, and each must have logs in ascending position order.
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
		if len(r.Logs) == 0 {
			return fmt.Errorf("index %d: %w", r.Index, ErrNoLogs)
		}
		for j := 1; j < len(r.Logs); j++ {
			if r.Logs[j].Position <= r.Logs[j-1].Position {
				return fmt.Errorf("index %d log %d: %w", r.Index, r.Logs[j].Position, ErrUnsorted)
			}
		}
	}
	return nil
}

// BuildProof returns the proof of the transactions at indices, out of all the block's transactions.
func BuildProof(transactions [][]byte, indices []uint64) ([]byte, error) {
	p := blockProof{Hashes: transactionHashes(transactions)}
	for _, index := range indices {
		if index >= uint64(len(transactions)) {
			return nil, fmt.Errorf("%w: %d of %d", ErrIndexOutOfRange, index, len(transactions))
		}
		p.Transactions = append(p.Transactions, transactions[index])
	}
	return rlp.EncodeToBytes(p)
}

// VerifyRecords checks with a proof from BuildProof that each record's transaction is in the block whose header has
// transactionsRoot, and that it succeeded. It does not prove a record's index or the number of transactions: a list of
// the tree's inner nodes rebuilds the same root.
func VerifyRecords(transactionsRoot common.Hash, records []Record, proof []byte) error {
	var p blockProof
	if err := rlp.DecodeBytes(proof, &p); err != nil {
		return fmt.Errorf("%w: %w", ErrProof, err)
	}
	if merkleRoot(p.Hashes) != transactionsRoot || len(p.Transactions) != len(records) {
		return ErrProof
	}
	for i, r := range records {
		if err := verifyRecord(p.Hashes, r, p.Transactions[i]); err != nil {
			return fmt.Errorf("record %d: %w", r.Index, err)
		}
	}
	return nil
}

func verifyRecord(hashes []common.Hash, r Record, transaction []byte) error {
	if r.Index >= uint64(len(hashes)) {
		return ErrIndexOutOfRange
	}
	// Two hashes joined are what an inner node of the tree hashes, and no transaction is that short.
	if len(transaction) == 2*common.HashLength || sha256.Sum256(transaction) != hashes[r.Index] {
		return ErrMismatch
	}
	m, err := parseMessage(transaction)
	if err != nil {
		return fmt.Errorf("decode transaction: %w", err)
	}
	id, err := transactionID(m)
	if err != nil {
		return err
	}
	if id != r.ID {
		return ErrMismatch
	}
	return checkSucceeded(m)
}

// CheckSucceeded returns ErrFailed unless a protobuf-encoded transaction's contract result is SUCCESS, the check
// VerifyRecords makes of each record's transaction.
func CheckSucceeded(transaction []byte) error {
	m, err := parseMessage(transaction)
	if err != nil {
		return fmt.Errorf("decode transaction: %w", err)
	}
	return checkSucceeded(m)
}

// checkSucceeded returns ErrFailed unless the transaction's contract result is SUCCESS.
func checkSucceeded(transaction message) error {
	encoded, err := transaction.one(transactionResult)
	if err != nil {
		return fmt.Errorf("transaction result: %w", err)
	}
	result, err := parseMessage(encoded)
	if err != nil {
		return fmt.Errorf("decode transaction result: %w", err)
	}
	if result.varints[resultContractRet] != contractRetSuccess {
		return ErrFailed
	}
	return nil
}
