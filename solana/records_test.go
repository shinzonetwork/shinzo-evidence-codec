package solana

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"
)

// testRecord returns a record with two accounts, a top-level instruction and an instruction it invoked.
func testRecord(index uint64) Record {
	return Record{
		Index:     index,
		Signature: [64]byte{byte(index)},
		Accounts: []Account{
			{Address: [32]byte{1}, Owner: [32]byte{9}, Before: 5, After: 3},
			{Address: [32]byte{2}, Owner: [32]byte{8}, After: 2},
		},
		Instructions: []Instruction{
			{Outer: 1, Accounts: [][32]byte{{1}, {2}, {9}}, Data: []byte{3, 2, 0, 0, 0, 0, 0, 0, 0}},
			{Outer: 1, Inner: 2, Accounts: [][32]byte{{1}}, Data: []byte{9}},
		},
	}
}

// A record can have accounts without instructions, as when another program reads a token account, and instructions
// without accounts, as when SetAuthority changes the mint.
func TestRecordsRoundTrip(t *testing.T) {
	t.Parallel()
	accountsOnly, instructionsOnly := testRecord(3), testRecord(5)
	accountsOnly.Instructions, instructionsOnly.Accounts = []Instruction{}, []Account{}
	records := []Record{testRecord(1), accountsOnly, instructionsOnly}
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
	cases := map[string]func(r []Record){
		"descending indices":      func(r []Record) { r[0].Index = 5 },
		"a repeated index":        func(r []Record) { r[0].Index = 4 },
		"descending accounts":     func(r []Record) { r[0].Accounts[0].Address = [32]byte{3} },
		"a repeated account":      func(r []Record) { r[0].Accounts[1].Address = r[0].Accounts[0].Address },
		"descending instructions": func(r []Record) { r[0].Instructions[0].Outer = 2 },
		"an inner before its top-level instruction": func(r []Record) {
			r[0].Instructions[0], r[0].Instructions[1] = r[0].Instructions[1], r[0].Instructions[0]
		},
		"a repeated instruction": func(r []Record) { r[0].Instructions[1].Inner = 0 },
	}
	for name, alter := range cases {
		records := []Record{testRecord(1), testRecord(4)}
		alter(records)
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

func TestRecordsEmpty(t *testing.T) {
	t.Parallel()
	record := Record{Index: 1}
	if _, _, err := EncodeRecords([]Record{record}); !errors.Is(err, ErrEmptyRecord) {
		t.Errorf("EncodeRecords = %v, want ErrEmptyRecord", err)
	}
	encoded, err := rlp.EncodeToBytes([]Record{record})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeRecords(encoded); !errors.Is(err, ErrEmptyRecord) {
		t.Errorf("DecodeRecords = %v, want ErrEmptyRecord", err)
	}
}
