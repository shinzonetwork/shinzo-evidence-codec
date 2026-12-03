package rule

import (
	"crypto/sha256"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shinzonetwork/shinzo-evidence-codec/statement"
)

// BlockHeader is a decoded block header. ReceiptsRoot and StateRoot are zero on a chain whose headers have none.
type BlockHeader struct {
	Number           uint64
	Hash             common.Hash
	ParentHash       common.Hash
	Time             uint64 // milliseconds
	TransactionsRoot common.Hash
	ReceiptsRoot     common.Hash
	StateRoot        common.Hash
}

// matches reports whether h is the header of the block s names.
func (h BlockHeader) matches(s statement.Statement) bool {
	return h.Hash.Hex() == s.Hash && h.ParentHash.Hex() == s.ParentHash && h.Number == s.Number &&
		s.ParentNumber+1 == s.Number && h.Time == s.Timestamp
}

// Log is a log an asset emitted. Position counts every log of the transaction, whatever its contract.
type Log struct {
	TransactionIndex uint64
	TransactionHash  common.Hash
	Position         uint64
	Topics           []common.Hash
	Data             []byte
}

// BlockHeader decodes a raw header of the chain.
func (c *Chain) BlockHeader(raw []byte) (BlockHeader, error) {
	return c.family.header(raw)
}

// Logs decodes an asset's logs from its encoded records, in block order, and returns the records' Merkle root.
func (c *Chain) Logs(asset string, records []byte) ([]Log, [sha256.Size]byte, error) {
	return c.family.logs(asset, records)
}
