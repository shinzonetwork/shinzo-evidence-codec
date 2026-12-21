package rule

import (
	"crypto/sha256"
	"slices"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shinzonetwork/shinzo-evidence-codec/statement"
)

// BlockHeader is a decoded block header. A root is zero on a chain whose headers have none: Tron headers have no
// ReceiptsRoot or StateRoot, and Solana headers have no roots.
type BlockHeader struct {
	Number           uint64
	ParentNumber     uint64 // skipped slots can put it below Number-1
	Hash             common.Hash
	ParentHash       common.Hash
	Time             uint64 // milliseconds
	TransactionsRoot common.Hash
	ReceiptsRoot     common.Hash
	StateRoot        common.Hash
}

// matches reports whether h is the header of the block s names. format writes a block hash the way s carries it.
func (h BlockHeader) matches(s statement.Statement, format func(common.Hash) string) bool {
	return format(h.Hash) == s.Hash && format(h.ParentHash) == s.ParentHash && h.Number == s.Number &&
		h.ParentNumber == s.ParentNumber && h.Time == s.Timestamp
}

// Log is a log an asset emitted. Position counts every log of the transaction, whatever its contract.
type Log struct {
	TransactionIndex uint64
	TransactionHash  common.Hash
	Position         uint64
	Topics           []common.Hash
	Data             []byte
}

// Attested is a signer's statement about a block.
type Attested struct {
	Signer    string
	Statement statement.Statement
}

// AgreedCapture is the state capture of an asset that counts at a block.
type AgreedCapture struct {
	statement.Capture

	// Whole is set when Required signers signed the capture's proof as well as its value, and no second proof has that
	// many. Where state is not proven, the wallet balances in the proof count only then.
	Whole bool
}

// BlockHeader decodes a raw header of the chain.
func (c *Chain) BlockHeader(raw []byte) (BlockHeader, error) {
	return c.family.header(raw)
}

// FormatHash returns h in the text form the chain's statements use for a block's hash and its parent's: 0x and
// lower-case hex on EVM chains and Tron, base58 on Solana. A caller compares a hash it holds with a statement's in this
// form, as the rule does when it matches a held header with a statement.
func (c *Chain) FormatHash(h common.Hash) string {
	return c.family.formatHash(h)
}

// Logs decodes an asset's logs from its encoded records, in block order, and returns the records' Merkle root.
func (c *Chain) Logs(asset string, records []byte) ([]Log, [sha256.Size]byte, error) {
	return c.family.logs(asset, records)
}

// Proven reports whether the chain's headers commit to logs and state, so that both can be proven. On any other chain
// they rest on the signers alone.
func (c *Chain) Proven() bool {
	return c.family.proven()
}

// AgreedCapture returns the capture of asset that counts at an accepted block, out of the statements that agree on it.
// Where state is proven any capture counts. Elsewhere one counts when Required listed signers signed its value, and none
// does when that is true of two values. Of several with one value it is the one most signers signed.
func (c *Chain) AgreedCapture(asset string, attested []Attested) (agreed AgreedCapture, ok bool) {
	if !c.Proven() {
		attested = slices.DeleteFunc(slices.Clone(attested), func(a Attested) bool { return !slices.Contains(c.config.Signers, a.Signer) })
	}
	captures := distinctCaptures(asset, attested)
	if !c.Proven() {
		captures = slices.DeleteFunc(captures, func(capture statement.Capture) bool {
			sameValue := func(other statement.Capture) bool { return other.Asset == asset && other.Value == capture.Value }
			return countSigners(attested, sameValue) < c.config.Required
		})
		if slices.ContainsFunc(captures, func(other statement.Capture) bool { return other.Value != captures[0].Value }) {
			return AgreedCapture{}, false
		}
	}
	most, whole := 0, 0
	for _, capture := range captures {
		signers := countSigners(attested, func(other statement.Capture) bool { return other == capture })
		if signers > most {
			most, agreed.Capture = signers, capture
		}
		if signers >= c.config.Required {
			whole++
		}
	}
	agreed.Whole = whole == 1
	return agreed, len(captures) > 0
}

// distinctCaptures returns the different captures of asset in attested.
func distinctCaptures(asset string, attested []Attested) []statement.Capture {
	var distinct []statement.Capture
	for _, a := range attested {
		for _, capture := range a.Statement.Captures {
			if capture.Asset == asset && !slices.Contains(distinct, capture) {
				distinct = append(distinct, capture)
			}
		}
	}
	return distinct
}

// countSigners returns how many signers have a capture that matches.
func countSigners(attested []Attested, matches func(statement.Capture) bool) int {
	signers := make(map[string]bool)
	for _, a := range attested {
		if slices.ContainsFunc(a.Statement.Captures, matches) {
			signers[a.Signer] = true
		}
	}
	return len(signers)
}
