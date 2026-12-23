package rule

import (
	"crypto/sha256"
	"testing"

	"github.com/shinzonetwork/shinzo-evidence-codec/statement"
)

func TestFormatHash(t *testing.T) {
	t.Parallel()
	hash := base58Hash(t, solanaHash)
	cases := []struct {
		name  string
		chain Config
		want  string
	}{
		{"ethereum", newFixture(t).chain, "0x37962015a91d4cab931ff1f2c636c389dde92c36bd8f642dbc6ffec805636c51"},
		{"tron", newTronFixture(t).chain, "0x37962015a91d4cab931ff1f2c636c389dde92c36bd8f642dbc6ffec805636c51"},
		{"solana", newSolanaFixture(t).chain, solanaHash},
	}
	for _, tc := range cases {
		c, err := New(tc.chain)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.FormatHash(hash); got != tc.want {
			t.Errorf("%s: FormatHash = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestAgreedCapture(t *testing.T) {
	t.Parallel()
	capture := func(value, proof string) statement.Capture {
		return statement.Capture{Asset: usd1, Value: value, ProofHash: sha256.Sum256([]byte(proof))}
	}
	const other = "dac17f958d2ee523a2206206994597c13d831ec7"
	listed := newFixture(t).chain.Signers
	signers := map[string]string{"a": listed[0], "b": listed[1], "c": listed[2], "unlisted": "unlisted"}
	signed := func(signer string, captures ...statement.Capture) Attested {
		return Attested{Signer: signers[signer], Statement: statement.Statement{Captures: captures}}
	}
	whole := func(value, proof string) *AgreedCapture { return &AgreedCapture{capture(value, proof), true} }
	valueOnly := func(value, proof string) *AgreedCapture { return &AgreedCapture{capture(value, proof), false} }
	cases := []struct {
		name     string
		attested []Attested
		proven   *AgreedCapture // where state is proven, nil for none
		signed   *AgreedCapture // where it is not
	}{
		{
			"no capture",
			[]Attested{signed("a"), signed("b", statement.Capture{Asset: other, Value: "7"})},
			nil, nil,
		},
		{
			"the same capture twice",
			[]Attested{signed("a", capture("7", "p")), signed("b", capture("7", "p"))},
			whole("7", "p"), whole("7", "p"),
		},
		{
			"one signer has none",
			[]Attested{signed("a"), signed("b", capture("7", "p"))},
			valueOnly("7", "p"), nil,
		},
		{
			"one signer has the value for another asset",
			[]Attested{signed("a", statement.Capture{Asset: other, Value: "7"}), signed("b", capture("7", "p"))},
			valueOnly("7", "p"), nil,
		},
		{
			"an unlisted signer has the same",
			[]Attested{signed("a", capture("7", "p")), signed("unlisted", capture("7", "p"))},
			whole("7", "p"), nil,
		},
		{
			"one signer twice",
			[]Attested{signed("a", capture("7", "p")), signed("a", capture("7", "p"))},
			valueOnly("7", "p"), nil,
		},
		{
			"one value with two proofs",
			[]Attested{signed("a", capture("7", "q")), signed("b", capture("7", "p"))},
			valueOnly("7", "q"), valueOnly("7", "q"),
		},
		{
			"one value with two proofs, one of them signed enough",
			[]Attested{signed("a", capture("7", "q")), signed("b", capture("7", "p")), signed("c", capture("7", "p"))},
			whole("7", "p"), whole("7", "p"),
		},
		{
			"one value with two proofs, both signed enough",
			[]Attested{signed("a", capture("7", "q")), signed("b", capture("7", "q")), signed("b", capture("7", "p")), signed("c", capture("7", "p"))},
			valueOnly("7", "q"), valueOnly("7", "q"),
		},
		{
			"two values with enough signers each",
			[]Attested{signed("a", capture("7", "p")), signed("b", capture("7", "p")), signed("b", capture("8", "q")), signed("c", capture("8", "q"))},
			valueOnly("7", "p"), nil,
		},
		{
			"two values, one with enough signers",
			[]Attested{signed("a", capture("8", "q")), signed("b", capture("7", "p")), signed("c", capture("7", "p"))},
			whole("7", "p"), whole("7", "p"),
		},
	}
	for _, tc := range cases {
		for chain, want := range map[string]*AgreedCapture{"eip155:1": tc.proven, "tron:728126428": tc.signed} {
			c := newFixture(t).chain
			c.Chain = chain
			if chain != "eip155:1" {
				c.Assets[0].SupplySlot = ""
			}
			r, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := r.AgreedCapture(usd1, tc.attested)
			if ok != (want != nil) || (ok && got != *want) {
				t.Errorf("%s on %s: %+v, %t, want %+v", tc.name, chain, got, ok, want)
			}
		}
	}
}
