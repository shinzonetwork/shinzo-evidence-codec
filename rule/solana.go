package rule

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/mr-tron/base58"

	"github.com/shinzonetwork/shinzo-evidence-codec/solana"
)

// solanaID is a Solana chain ID in CAIP-2 form, the reference being the first 32 characters of the genesis hash in
// base58.
var solanaID = regexp.MustCompile(`^solana:[1-9A-HJ-NP-Za-km-z]{32}$`)

// solanaChain is the family of Solana. Its headers and records rest on the signers, and a block's parent is more than
// one slot below it when the slots between were skipped.
type solanaChain struct{}

func newSolana(c Config) (solanaChain, error) {
	if !solanaID.MatchString(c.Chain) {
		return solanaChain{}, fmt.Errorf("%w: chain %q is not solana with a 32-character base58 reference", ErrSettings, c.Chain)
	}
	for _, a := range c.Assets {
		if mint, err := base58.Decode(a.ID); err != nil || len(mint) != 32 {
			return solanaChain{}, fmt.Errorf("%w: asset %q is not a base58 mint address", ErrSettings, a.ID)
		}
		if a.SupplySlot != "" {
			return solanaChain{}, fmt.Errorf("%w: asset %s has a supply slot, and Solana proves no state", ErrSettings, a.ID)
		}
	}
	return solanaChain{}, nil
}

func (solanaChain) header(raw []byte) (BlockHeader, error) {
	h, err := solana.HeaderFromRaw(raw)
	if err != nil {
		return BlockHeader{}, err
	}
	return BlockHeader{
		Number: h.Slot, ParentNumber: h.ParentSlot, Hash: h.Hash, ParentHash: h.ParentHash,
		Time: h.Time * uint64(time.Second/time.Millisecond),
	}, nil
}

// formatHash writes a block hash in base58, as Solana's RPC does.
func (solanaChain) formatHash(h common.Hash) string { return base58.Encode(h[:]) }

func (solanaChain) block(BlockHeader) blockChecks {
	return solanaBlock{}
}

// logs returns errors.ErrUnsupported. Solana records hold token-program instructions, which solana.DecodeInstruction
// reads.
func (solanaChain) logs(string, []byte) ([]Log, [sha256.Size]byte, error) {
	return nil, [sha256.Size]byte{}, fmt.Errorf("solana records hold no logs: %w", errors.ErrUnsupported)
}

func (solanaChain) proven() bool { return false }

type solanaBlock struct{}

// records counts the records and returns their root. A node's getBlock answer carries none of the block's entries,
// and the token balances and inner instructions a record holds are results of running the transactions, which no
// block hash commits to, so records come with no proof.
func (solanaBlock) records(_ Asset, records, proof []byte) (uint64, [sha256.Size]byte, error) {
	if len(proof) != 0 {
		return 0, [sha256.Size]byte{}, errors.New("solana records take no proof")
	}
	decoded, root, err := solana.DecodeRecords(records)
	if err != nil {
		return 0, root, err
	}
	return uint64(len(decoded)), root, nil
}

// capture returns errors.ErrUnsupported, since a Solana block statement carries no state.
func (solanaBlock) capture(Asset, []byte) (string, error) {
	return "", fmt.Errorf("solana statements carry no state: %w", errors.ErrUnsupported)
}
