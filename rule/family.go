package rule

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
)

// family decodes and checks what differs between chain families. Its constructor validates the chain ID and assets once.
type family interface {
	// header decodes a raw header.
	header(raw []byte) (BlockHeader, error)
	// formatHash writes a block hash as the family's statements carry it.
	formatHash(h common.Hash) string
	// block returns the checks of the block with header h.
	block(h BlockHeader) blockChecks
	// logs decodes an asset's logs from its encoded records and returns the records' Merkle root.
	logs(asset string, records []byte) ([]Log, [sha256.Size]byte, error)
	// proven reports whether headers commit to logs and state.
	proven() bool
}

// blockChecks checks records and state captures against one block's commitments. A family whose chain does not
// commit to a part still decodes it, so its count, root or value is compared, and skips only the proof.
type blockChecks interface {
	records(asset Asset, records, proof []byte) (count uint64, root [sha256.Size]byte, err error)
	capture(asset Asset, proof []byte) (value string, err error)
}

// newFamily picks the family by the chain ID's CAIP-2 namespace.
func newFamily(c Config) (family, error) {
	namespace, _, _ := strings.Cut(c.Chain, ":")
	switch namespace {
	case "eip155":
		return newEVM(c)
	case "tron":
		return newTron(c)
	case "solana":
		return newSolana(c)
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupportedChain, c.Chain)
}
