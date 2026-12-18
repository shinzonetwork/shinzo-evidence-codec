package tron

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
	"google.golang.org/protobuf/encoding/protowire"
)

const contractRetRevert = 2

// testTransaction encodes a transaction with the given contract result. seed sets it apart from the others.
func testTransaction(seed byte, contractRet uint64) []byte {
	raw := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte{seed})
	result := protowire.AppendVarint(protowire.AppendTag(nil, resultContractRet, protowire.VarintType), contractRet)
	b := protowire.AppendBytes(protowire.AppendTag(nil, transactionRaw, protowire.BytesType), raw)
	b = protowire.AppendBytes(protowire.AppendTag(b, 2, protowire.BytesType), make([]byte, 65)) // signature
	return protowire.AppendBytes(protowire.AppendTag(b, transactionResult, protowire.BytesType), result)
}

// testBlock returns five transactions, the third of them without a contract result and the fourth reverted.
func testBlock() [][]byte {
	transactions := make([][]byte, 5)
	for i := range transactions {
		transactions[i] = testTransaction(byte(i), contractRetSuccess)
	}
	transactions[2] = testTransaction(2, 0)
	transactions[3] = testTransaction(3, contractRetRevert)
	return transactions
}

// testRecord returns the record of the transaction at index, with one log.
func testRecord(t *testing.T, transactions [][]byte, index uint64) Record {
	t.Helper()
	id, err := TransactionID(transactions[index])
	if err != nil {
		t.Fatal(err)
	}
	return Record{Index: index, ID: id, Logs: []Log{{Position: 1, Topics: []common.Hash{{0x01}, {0x02}}, Data: []byte{0x03}}}}
}

func TestRecordsRoundTrip(t *testing.T) {
	t.Parallel()
	transactions := testBlock()
	records := []Record{testRecord(t, transactions, 1), testRecord(t, transactions, 4)}
	encoded, root, err := EncodeRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	got, gotRoot, err := DecodeRecords(encoded)
	if err != nil || gotRoot != root || !reflect.DeepEqual(got, records) {
		t.Errorf("DecodeRecords = %+v, %x, %v; want %+v, %x", got, gotRoot, err, records, root)
	}
}

func TestRecordsOrder(t *testing.T) {
	t.Parallel()
	transactions := testBlock()
	first, second := testRecord(t, transactions, 1), testRecord(t, transactions, 4)
	descendingLogs, repeatedLogs := first, first
	descendingLogs.Logs = []Log{{Position: 2}, {Position: 1}}
	repeatedLogs.Logs = []Log{{Position: 1}, {Position: 1}}
	for name, records := range map[string][]Record{
		"descending":               {second, first},
		"repeated":                 {first, first},
		"descending log positions": {descendingLogs},
		"repeated log positions":   {repeatedLogs},
	} {
		if _, _, err := EncodeRecords(records); !errors.Is(err, ErrUnsorted) {
			t.Errorf("%s: EncodeRecords = %v, want ErrUnsorted", name, err)
		}
		encoded, err := rlp.EncodeToBytes(records)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := DecodeRecords(encoded); !errors.Is(err, ErrUnsorted) {
			t.Errorf("%s: DecodeRecords = %v, want ErrUnsorted", name, err)
		}
	}
}

func TestRecordsWithoutLogs(t *testing.T) {
	t.Parallel()
	record := testRecord(t, testBlock(), 1)
	record.Logs = nil
	if _, _, err := EncodeRecords([]Record{record}); !errors.Is(err, ErrNoLogs) {
		t.Errorf("EncodeRecords = %v, want ErrNoLogs", err)
	}
	encoded, err := rlp.EncodeToBytes([]Record{record})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeRecords(encoded); !errors.Is(err, ErrNoLogs) {
		t.Errorf("DecodeRecords = %v, want ErrNoLogs", err)
	}
}

func TestCheckSucceeded(t *testing.T) {
	t.Parallel()
	transactions := testBlock()
	for i, want := range map[int]error{1: nil, 2: ErrFailed, 3: ErrFailed} {
		if err := CheckSucceeded(transactions[i]); !errors.Is(err, want) {
			t.Errorf("transaction %d: CheckSucceeded = %v, want %v", i, err, want)
		}
	}
	if err := CheckSucceeded([]byte{0x01}); err == nil || errors.Is(err, ErrFailed) {
		t.Errorf("CheckSucceeded of bytes that are not a transaction = %v, want a decode error", err)
	}
}

func TestVerifyRecords(t *testing.T) {
	t.Parallel()
	transactions := testBlock()
	root := TransactionsRoot(transactions)
	hash := func(i int) common.Hash { return sha256.Sum256(transactions[i]) }
	cases := []struct {
		name    string
		alter   func(records []Record, p *blockProof)
		wantErr error
	}{
		{"as built", func([]Record, *blockProof) {}, nil},
		{"another index", func(r []Record, _ *blockProof) { r[0].Index = 2 }, ErrMismatch},
		{"an index past the block", func(r []Record, _ *blockProof) { r[1].Index = 5 }, ErrIndexOutOfRange},
		{"another ID", func(r []Record, _ *blockProof) { r[0].ID = r[1].ID }, ErrMismatch},
		{"another transaction", func(_ []Record, p *blockProof) { p.Transactions[0] = testTransaction(9, contractRetSuccess) }, ErrMismatch},
		{"a transaction missing", func(_ []Record, p *blockProof) { p.Transactions = p.Transactions[:1] }, ErrProof},
		{"a changed hash", func(_ []Record, p *blockProof) { p.Hashes[0][0]++ }, ErrProof},
		{"a hash missing", func(_ []Record, p *blockProof) { p.Hashes = p.Hashes[:4] }, ErrProof},
		{"a transaction without a contract result", func(r []Record, p *blockProof) {
			r[0] = testRecord(t, transactions, 2)
			p.Transactions[0] = transactions[2]
		}, ErrFailed},
		{"a reverted transaction", func(r []Record, p *blockProof) {
			r[0] = testRecord(t, transactions, 3)
			p.Transactions[0] = transactions[3]
		}, ErrFailed},
		// The inner nodes of the first level rebuild the same root, and the bytes the first of them hashes are offered as
		// the transaction at its place.
		{"an inner node as a transaction", func(r []Record, p *blockProof) {
			node := append(hash(0).Bytes(), hash(1).Bytes()...)
			p.Hashes = []common.Hash{sha256.Sum256(node), sha256.Sum256(append(hash(2).Bytes(), hash(3).Bytes()...)), hash(4)}
			p.Transactions[0], r[0].Index, r[1].Index = node, 0, 2
		}, ErrMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			records := []Record{testRecord(t, transactions, 1), testRecord(t, transactions, 4)}
			p := blockProof{Hashes: transactionHashes(transactions), Transactions: [][]byte{transactions[1], transactions[4]}}
			tc.alter(records, &p)
			encoded, err := rlp.EncodeToBytes(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyRecords(root, records, encoded); !errors.Is(err, tc.wantErr) {
				t.Errorf("VerifyRecords = %v, want %v", err, tc.wantErr)
			}
		})
	}
	if err := VerifyRecords(root, nil, []byte{0x01}); !errors.Is(err, ErrProof) {
		t.Errorf("VerifyRecords of a proof that does not decode = %v, want ErrProof", err)
	}
}

func TestBuildProof(t *testing.T) {
	t.Parallel()
	_, transactions, err := SplitBlock(loadBlock(t))
	if err != nil {
		t.Fatal(err)
	}
	var records []Record
	var indices []uint64
	for _, index := range []uint64{0, 98, 316} { // the result of transaction 98 has fields Tron.proto does not
		records, indices = append(records, testRecord(t, transactions, index)), append(indices, index)
	}
	proof, err := BuildProof(transactions, indices)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRecords(TransactionsRoot(transactions), records, proof); err != nil {
		t.Error(err)
	}
	if _, err := BuildProof(transactions, []uint64{uint64(len(transactions))}); !errors.Is(err, ErrIndexOutOfRange) {
		t.Errorf("BuildProof past the block = %v, want ErrIndexOutOfRange", err)
	}
}
