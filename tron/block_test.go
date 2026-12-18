package tron

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"google.golang.org/protobuf/encoding/protowire"
)

// loadBlock reads mainnet block 77622670 as a node's gRPC API returned it. Some of its transaction results carry fields
// that are not in Tron.proto, which the transactions root covers.
func loadBlock(t *testing.T) []byte {
	t.Helper()
	compressed, err := os.ReadFile(filepath.Join("testdata", "block-77622670.pb.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	block, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return block
}

// The ID, parent, time and transaction count are what the node's HTTP API says about the block.
func TestBlock(t *testing.T) {
	t.Parallel()
	raw, transactions, err := SplitBlock(loadBlock(t))
	if err != nil {
		t.Fatal(err)
	}
	h, err := HeaderFromRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := Header{
		ID:               common.HexToHash("0x0000000004a06d8e586323c11592f96ad3acd87e67455a3b1bfeb9208040540b"),
		ParentID:         common.HexToHash("0x0000000004a06d8d950565903fbdc5ac4ef414acbb76d4f9ddbd3d23c36d2198"),
		TransactionsRoot: common.HexToHash("0x65c184557faa6267955398956c26ffb727659c71fe94535b1a0f96793c35ca00"),
		Number:           77622670,
		Time:             1_763_529_525_000,
	}
	if h != want {
		t.Errorf("HeaderFromRaw = %+v, want %+v", h, want)
	}
	if len(transactions) != 317 || TransactionsRoot(transactions) != h.TransactionsRoot {
		t.Errorf("%d transactions with root %s, want 317 with the header's", len(transactions), TransactionsRoot(transactions))
	}
	id, err := TransactionID(transactions[0])
	if err != nil || id != common.HexToHash("0x93fd564a43eec2b0f37d1c356362bc7a29b333bdac34218fcc3b13d16b7c9601") {
		t.Errorf("TransactionID = %s, %v", id, err)
	}
}

func TestTransactionsRootEmpty(t *testing.T) {
	t.Parallel()
	if got := TransactionsRoot(nil); got != (common.Hash{}) {
		t.Errorf("TransactionsRoot(nil) = %s, want zero", got)
	}
}

func TestDecodeRejects(t *testing.T) {
	t.Parallel()
	raw, transactions, err := SplitBlock(loadBlock(t))
	if err != nil {
		t.Fatal(err)
	}
	header := func(b []byte) error { _, err := HeaderFromRaw(b); return err }
	block := func(b []byte) error { _, _, err := SplitBlock(b); return err }
	transaction := func(b []byte) error { _, err := TransactionID(b); return err }
	parentOf := func(size int) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, rawParentHash, protowire.BytesType), make([]byte, size))
	}
	cases := []struct {
		name   string
		decode func(b []byte) error
		b      []byte
	}{
		{"a truncated header", header, raw[:len(raw)-1]},
		{"a header without a parent", header, protowire.AppendVarint(protowire.AppendTag(nil, rawNumber, protowire.VarintType), 1)},
		{"a header with a short parent", header, parentOf(31)},
		{"a header with two parents", header, append(slices.Clone(raw), parentOf(32)...)},
		{"a block without a header", block, protowire.AppendBytes(protowire.AppendTag(nil, blockTransactions, protowire.BytesType), transactions[0])},
		{"a transaction without raw data", transaction, protowire.AppendVarint(protowire.AppendTag(nil, rawNumber, protowire.VarintType), 1)},
		{"a truncated transaction", transaction, transactions[0][:10]},
	}
	for _, tc := range cases {
		if err := tc.decode(tc.b); err == nil {
			t.Errorf("%s: decoded %s", tc.name, hex.EncodeToString(tc.b[:min(len(tc.b), 20)]))
		}
	}
}
