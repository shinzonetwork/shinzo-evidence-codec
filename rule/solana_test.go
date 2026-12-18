package rule

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/mr-tron/base58"

	"github.com/shinzonetwork/shinzo-evidence-codec/solana"
	"github.com/shinzonetwork/shinzo-evidence-codec/statement"
)

const (
	solanaChainID = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
	solanaUSDT    = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"

	// Slot 483126812 of Solana mainnet as getBlock reports it. Its parent is slot 483126807: the four slots between
	// were skipped.
	solanaSlot       = 483126812
	solanaParentSlot = 483126807
	solanaHash       = "4jzCJuyrm2gzvW8J794boQqb612wuREgoZU2zfuGWtvk"
	solanaParentHash = "Ggr8HeyWFXHHqbgbj9uYNUCUveKj4yvYVxnub4NX1hTM"
)

// newSolanaFixture returns the fixture for slot 483126812 with one USDT record, which is made up. Two signers are
// required.
func newSolanaFixture(t *testing.T) *fixture {
	t.Helper()
	h := solana.Header{
		Slot: solanaSlot, ParentSlot: solanaParentSlot, Hash: base58Hash(t, solanaHash), ParentHash: base58Hash(t, solanaParentHash),
		Time: 1_797_623_559,
	}
	raw, err := solana.EncodeHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	records, root, err := solana.EncodeRecords([]solana.Record{{
		Index:    7,
		Accounts: []solana.Account{{Address: [32]byte{1}, Owner: [32]byte{2}, Before: 10, After: 4}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	f.chain = Config{Chain: solanaChainID, Signers: f.chain.Signers, Required: 2, Assets: []Asset{{ID: solanaUSDT}}}
	f.statement = statement.Statement{
		Chain: solanaChainID, Number: solanaSlot, Hash: solanaHash, ParentHash: solanaParentHash, ParentNumber: solanaParentSlot,
		Timestamp: h.Time * 1000, Status: statement.StatusFinalized, Extractor: "test", Filter: statement.FilterSolanaToken,
		HeaderHash: sha256.Sum256(raw), Items: 1126,
		Claims: []statement.Claim{{Asset: solanaUSDT, Count: 1, Root: root}},
	}
	f.raw = raw
	f.docs = Documents{
		Headers:  []Header{{Hash: solanaHash, Raw: raw}},
		Evidence: []Evidence{{BlockHash: solanaHash, Asset: solanaUSDT, Records: records}},
	}
	return f
}

func TestCheckSolana(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		// alter changes the documents and the statement both required signers sign.
		alter       func(f *fixture)
		wantReason  string // empty when the height is accepted
		wantResults []string
	}{
		{"a block after skipped slots", func(*fixture) {}, "", []string{"", ""}},
		{
			"a statement whose parent is the slot below",
			func(f *fixture) { f.statement.ParentNumber = solanaSlot - 1 },
			ReasonNoAgreement,
			[]string{ReasonBadHeader, ReasonBadHeader},
		},
		{
			"block hashes in hex",
			func(f *fixture) {
				hash := base58Hash(t, solanaHash).Hex()
				f.statement.Hash, f.statement.ParentHash = hash, base58Hash(t, solanaParentHash).Hex()
				f.docs.Headers[0].Hash, f.docs.Evidence[0].BlockHash = hash, hash
			},
			ReasonNoAgreement,
			[]string{ReasonBadHeader, ReasonBadHeader},
		},
		{
			"records with a proof",
			func(f *fixture) { f.docs.Evidence[0].Proof = []byte{0x01} },
			ReasonNoAgreement,
			[]string{ReasonEvidence, ReasonEvidence},
		},
		{
			"a statement that names a state capture",
			func(f *fixture) {
				f.statement.Captures = []statement.Capture{{Asset: solanaUSDT, Value: "1", ProofHash: sha256.Sum256([]byte{0x01})}}
				f.docs.Captures = []Capture{{BlockHash: solanaHash, Asset: solanaUSDT, Value: "1", Proof: []byte{0x01}}}
			},
			ReasonNoAgreement,
			[]string{ReasonBadCapture, ReasonBadCapture},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSolanaFixture(t)
			tc.alter(f)
			f.docs.Attestations = []Attestation{f.attest(t, 0, f.statement), f.attest(t, 1, f.statement)}
			c, err := New(f.chain)
			if err != nil {
				t.Fatal(err)
			}
			v := c.Check(solanaSlot, &Block{Number: solanaParentSlot, Hash: solanaParentHash}, f.docs)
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

func TestNewRejectsSolana(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		alter func(f *fixture, c *Config)
		want  error
	}{
		"the whole genesis hash as reference": {func(_ *fixture, c *Config) { c.Chain = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" }, ErrSettings},
		"a mint in hex":                       {func(_ *fixture, c *Config) { c.Assets[0].ID = hex.EncodeToString(base58Hash(t, solanaUSDT).Bytes()) }, ErrSettings},
		"a mint one byte short":               {func(_ *fixture, c *Config) { c.Assets[0].ID = base58.Encode(make([]byte, 31)) }, ErrSettings},
		"a supply slot":                       {func(_ *fixture, c *Config) { c.Assets[0].SupplySlot = "0x1" }, ErrSettings},
		"half of the signers required":        {func(f *fixture, c *Config) { c.Signers = append(slices.Clone(c.Signers), f.key(3)) }, ErrMajority},
	}
	for name, tc := range cases {
		f := newSolanaFixture(t)
		c := f.chain
		tc.alter(f, &c)
		if _, err := New(c); !errors.Is(err, tc.want) {
			t.Errorf("%s: New = %v, want %v", name, err, tc.want)
		}
	}
}

func base58Hash(t *testing.T, s string) common.Hash {
	t.Helper()
	b, err := base58.Decode(s)
	if err != nil || len(b) != common.HashLength {
		t.Fatalf("%q is not a 32-byte base58 value: %v", s, err)
	}
	return common.Hash(b)
}
