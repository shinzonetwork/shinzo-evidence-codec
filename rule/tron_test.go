package rule

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/shinzonetwork/shinzo-evidence-codec/statement"
	"github.com/shinzonetwork/shinzo-evidence-codec/tron"
)

const (
	tronUSDT   = "a614f803b6fd780986a42c78ec9c7f77e6ded13c"
	tronVector = "tron-88527859"
)

// tronNode is what nodes answered for one block: the block as the gRPC API returns it, the logs of each transaction, and
// USDT's supply and one wallet's balance, read in one simulated call that also returned the block's number and parent.
type tronNode struct {
	Chain    string        `json:"chain"`
	Block    hexutil.Bytes `json:"block"`
	Receipts []struct {
		ID  string `json:"id"`
		Log []struct {
			Address string   `json:"address"`
			Topics  []string `json:"topics"`
			Data    string   `json:"data"`
		} `json:"log"`
	} `json:"receipts"`
	Supply string `json:"supply"`
	Wallet struct {
		Address common.Address `json:"address"`
		Balance string         `json:"balance"`
	} `json:"wallet"`
}

// tronOutputs is what the codec writes for the block, for other implementations to check themselves against.
type tronOutputs struct {
	RawHeader   hexutil.Bytes `json:"rawHeader"`
	Records     hexutil.Bytes `json:"records"`
	RecordsRoot hexutil.Bytes `json:"recordsRoot"`
	Proof       hexutil.Bytes `json:"proof"`
	Reading     hexutil.Bytes `json:"reading"`
	Statement   hexutil.Bytes `json:"statement"`
}

// tronFixture is a Tron block with its USDT records and reading, and the statement a generator signs for it. Two
// signers are required.
type tronFixture struct {
	*fixture

	logs    []Log // the block's USDT logs, from the node's receipts
	outputs tronOutputs
}

func newTronFixture(t *testing.T) *tronFixture {
	t.Helper()
	node := loadTronNode(t)
	raw, transactions, err := tron.SplitBlock(node.Block)
	if err != nil {
		t.Fatal(err)
	}
	h, err := tron.HeaderFromRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(node.Receipts) != len(transactions) || tron.TransactionsRoot(transactions) != h.TransactionsRoot {
		t.Fatal("the node's transactions do not rebuild the header's root")
	}
	records, logs := tronRecords(t, node, transactions)
	encoded, root, err := tron.EncodeRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	indices := make([]uint64, len(records))
	for i, r := range records {
		indices[i] = r.Index
	}
	proof, err := tron.BuildProof(transactions, indices)
	if err != nil {
		t.Fatal(err)
	}
	supply, balance := decimal(t, node.Supply), decimal(t, node.Wallet.Balance)
	reading, err := tron.Reading{Supply: supply, Wallets: []tron.WalletBalance{{Address: node.Wallet.Address, Balance: balance}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}

	hash := h.ID.Hex()
	f := &tronFixture{fixture: newFixture(t), logs: logs}
	f.chain = Config{Chain: node.Chain, Signers: f.chain.Signers, Required: 2, Assets: []Asset{{ID: tronUSDT}}}
	f.statement = statement.Statement{
		Chain: node.Chain, Number: h.Number, Hash: hash, ParentHash: h.ParentID.Hex(), ParentNumber: h.Number - 1, Timestamp: h.Time,
		Status: statement.StatusFinalized, Extractor: "vectors", Filter: statement.FilterTronContractLog,
		HeaderHash: sha256.Sum256(raw), Items: uint64(len(transactions)),
		Claims:   []statement.Claim{{Asset: tronUSDT, Count: uint64(len(records)), Root: root}},
		Captures: []statement.Capture{{Asset: tronUSDT, Value: node.Supply, ProofHash: sha256.Sum256(reading)}},
	}
	f.raw = raw
	f.docs = Documents{
		Headers:  []Header{{Hash: hash, Raw: raw}},
		Evidence: []Evidence{{BlockHash: hash, Asset: tronUSDT, Records: encoded, Proof: proof}},
		Captures: []Capture{{BlockHash: hash, Asset: tronUSDT, Value: node.Supply, Proof: reading}},
	}
	statementBytes, err := f.statement.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.outputs = tronOutputs{RawHeader: raw, Records: encoded, RecordsRoot: root[:], Proof: proof, Reading: reading, Statement: statementBytes}
	return f
}

// tronRecords returns the records of the transactions with a USDT log, encoded as a generator encodes them, and those
// logs.
func tronRecords(t *testing.T, node tronNode, transactions [][]byte) ([]tron.Record, []Log) {
	t.Helper()
	var records []tron.Record
	var logs []Log
	for i, receipt := range node.Receipts {
		id, err := tron.TransactionID(transactions[i])
		if err != nil || hex.EncodeToString(id[:]) != receipt.ID {
			t.Fatalf("transaction %d has ID %s, its receipt %s: %v", i, id, receipt.ID, err)
		}
		record := tron.Record{Index: uint64(i), ID: id}
		for position, l := range receipt.Log {
			if l.Address != tronUSDT {
				continue
			}
			topics := make([]common.Hash, len(l.Topics))
			for j, topic := range l.Topics {
				topics[j] = common.HexToHash(topic)
			}
			record.Logs = append(record.Logs, tron.Log{Position: uint64(position), Topics: topics, Data: common.FromHex(l.Data)})
			logs = append(logs, Log{TransactionIndex: uint64(i), TransactionHash: id, Position: uint64(position), Topics: topics, Data: common.FromHex(l.Data)})
		}
		if len(record.Logs) > 0 {
			records = append(records, record)
		}
	}
	if len(records) == 0 {
		t.Fatal("the block has no USDT record")
	}
	return records, logs
}

// TestTronVector checks one Tron block end to end: the rule accepts it, every USDT log reads back from its records, and
// the codec's outputs equal the vector file.
func TestTronVector(t *testing.T) {
	t.Parallel()
	f := newTronFixture(t)
	c, err := New(f.chain)
	if err != nil {
		t.Fatal(err)
	}
	f.docs.Attestations = []Attestation{f.attest(t, 0, f.statement), f.attest(t, 1, f.statement)}
	if v := c.Check(f.statement.Number, &Block{Number: f.statement.ParentNumber, Hash: f.statement.ParentHash}, f.docs); !v.Accepted {
		t.Fatalf("Check = reason %q, results %+v", v.Reason, v.Results)
	}
	logs, root, err := c.Logs(tronUSDT, f.docs.Evidence[0].Records)
	if err != nil || root != f.statement.Claims[0].Root || !reflect.DeepEqual(logs, f.logs) {
		t.Errorf("Logs = %d logs with root %x, %v; want %d with root %x", len(logs), root, err, len(f.logs), f.statement.Claims[0].Root)
	}
	if want := loadTronOutputs(t); !reflect.DeepEqual(f.outputs, want) {
		b, _ := json.MarshalIndent(f.outputs, "", "  ")
		t.Fatalf("codec outputs differ from %s.json; they are now:\n%s", tronVector, b)
	}
}

func TestCheckTron(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		// alter changes the documents and returns the statements of the two required signers.
		alter       func(t *testing.T, f *tronFixture) [2]statement.Statement
		wantReason  string // empty when the height is accepted
		wantResults []string
	}{
		{
			"one signer has no reading",
			func(_ *testing.T, f *tronFixture) [2]statement.Statement {
				without := f.statement
				without.Captures = nil
				return [2]statement.Statement{f.statement, without}
			},
			"",
			[]string{"", ""},
		},
		{
			"the signers have different supplies",
			func(t *testing.T, f *tronFixture) [2]statement.Statement {
				t.Helper()
				reading, err := tron.Reading{Supply: big.NewInt(1)}.Encode()
				if err != nil {
					t.Fatal(err)
				}
				other := f.statement
				other.Captures = []statement.Capture{{Asset: tronUSDT, Value: "1", ProofHash: sha256.Sum256(reading)}}
				f.docs.Captures = append(f.docs.Captures, Capture{BlockHash: f.statement.Hash, Asset: tronUSDT, Value: "1", Proof: reading})
				return [2]statement.Statement{f.statement, other}
			},
			"",
			[]string{"", ""},
		},
		{
			"a reading that holds another supply than the one signed",
			func(_ *testing.T, f *tronFixture) [2]statement.Statement {
				s := f.statement
				s.Captures = []statement.Capture{{Asset: tronUSDT, Value: "1", ProofHash: s.Captures[0].ProofHash}}
				f.docs.Captures[0].Value = "1"
				return [2]statement.Statement{s, s}
			},
			ReasonNoAgreement,
			[]string{ReasonBadCapture, ReasonBadCapture},
		},
		{
			"records whose transaction is not in the block",
			func(t *testing.T, f *tronFixture) [2]statement.Statement {
				t.Helper()
				records, _, err := tron.DecodeRecords(f.docs.Evidence[0].Records)
				if err != nil {
					t.Fatal(err)
				}
				records[0].ID[0]++
				encoded, root, err := tron.EncodeRecords(records)
				if err != nil {
					t.Fatal(err)
				}
				f.docs.Evidence[0].Records = encoded
				s := f.statement
				s.Claims = []statement.Claim{{Asset: tronUSDT, Count: s.Claims[0].Count, Root: root}}
				return [2]statement.Statement{s, s}
			},
			ReasonNoAgreement,
			[]string{ReasonEvidence, ReasonEvidence},
		},
		{
			"a height that is not the header's",
			func(_ *testing.T, f *tronFixture) [2]statement.Statement {
				f.statement.Number++
				f.statement.ParentNumber++
				return [2]statement.Statement{f.statement, f.statement}
			},
			ReasonNoAgreement,
			[]string{ReasonBadHeader, ReasonBadHeader},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newTronFixture(t)
			statements := tc.alter(t, f)
			f.docs.Attestations = []Attestation{f.attest(t, 0, statements[0]), f.attest(t, 1, statements[1])}
			c, err := New(f.chain)
			if err != nil {
				t.Fatal(err)
			}
			v := c.Check(f.statement.Number, nil, f.docs)
			results := make([]string, len(v.Results))
			for i, r := range v.Results {
				results[i] = r.Reason
			}
			if v.Accepted != (tc.wantReason == "") || v.Reason != tc.wantReason || !slices.Equal(results, tc.wantResults) {
				t.Errorf("Check = accepted %v, reason %q, results %q; want reason %q, results %q", v.Accepted, v.Reason, results, tc.wantReason, tc.wantResults)
			}
		})
	}
}

func TestNewRejectsTron(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		alter func(f *tronFixture, c *Config)
		want  error
	}{
		"a hex reference":                 {func(_ *tronFixture, c *Config) { c.Chain = "tron:0x2b6653dc" }, ErrSettings},
		"a contract with its 0x41 prefix": {func(_ *tronFixture, c *Config) { c.Assets[0].ID = "41" + tronUSDT }, ErrSettings},
		"a base58 contract":               {func(_ *tronFixture, c *Config) { c.Assets[0].ID = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" }, ErrSettings},
		"an upper-case contract":          {func(_ *tronFixture, c *Config) { c.Assets[0].ID = strings.ToUpper(tronUSDT) }, ErrSettings},
		"a supply slot":                   {func(_ *tronFixture, c *Config) { c.Assets[0].SupplySlot = "0x1" }, ErrSettings},
		"half of the signers required":    {func(f *tronFixture, c *Config) { c.Signers = append(slices.Clone(c.Signers), f.key(3)) }, ErrMajority},
	}
	for name, tc := range cases {
		f := newTronFixture(t)
		c := f.chain
		tc.alter(f, &c)
		if _, err := New(c); !errors.Is(err, tc.want) {
			t.Errorf("%s: New = %v, want %v", name, err, tc.want)
		}
	}
}

func decimal(t *testing.T, s string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("%q is not a decimal number", s)
	}
	return n
}

func loadTronNode(t *testing.T) tronNode {
	t.Helper()
	compressed, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", tronVector+".node.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	var node tronNode
	if err := json.NewDecoder(z).Decode(&node); err != nil {
		t.Fatal(err)
	}
	return node
}

func loadTronOutputs(t *testing.T) tronOutputs {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", tronVector+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var want tronOutputs
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	return want
}
