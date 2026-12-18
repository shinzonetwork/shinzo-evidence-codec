package rule

import (
	"crypto/sha256"
	"fmt"
	"regexp"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shinzonetwork/shinzo-evidence-codec/tron"
)

// tronID is a Tron chain ID in CAIP-2 form, the reference in base 10 without leading zeros.
var tronID = regexp.MustCompile(`^tron:[1-9][0-9]*$`)

// tronChain is the family of Tron, whose headers commit to transactions but not to logs or state.
type tronChain struct{}

func newTron(c Config) (tronChain, error) {
	if !tronID.MatchString(c.Chain) {
		return tronChain{}, fmt.Errorf("%w: chain %q is not tron with a decimal reference", ErrSettings, c.Chain)
	}
	// A supply rests on the signers alone. If half of them or fewer were enough, two groups could sign two supplies.
	if 2*c.Required <= len(c.Signers) {
		return tronChain{}, fmt.Errorf("%w: %d of %d", ErrMajority, c.Required, len(c.Signers))
	}
	for _, a := range c.Assets {
		if !contractID.MatchString(a.ID) {
			return tronChain{}, fmt.Errorf("%w: asset %q is not 40 lower-case hex digits", ErrSettings, a.ID)
		}
		if a.SupplySlot != "" {
			return tronChain{}, fmt.Errorf("%w: asset %s has a supply slot, and Tron proves no state", ErrSettings, a.ID)
		}
	}
	return tronChain{}, nil
}

func (tronChain) header(raw []byte) (BlockHeader, error) {
	h, err := tron.HeaderFromRaw(raw)
	if err != nil {
		return BlockHeader{}, err
	}
	return BlockHeader{
		Number: h.Number, ParentNumber: h.Number - 1, Hash: h.ID, ParentHash: h.ParentID, Time: h.Time,
		TransactionsRoot: h.TransactionsRoot,
	}, nil
}

func (tronChain) formatHash(h common.Hash) string { return h.Hex() }

func (tronChain) block(h BlockHeader) blockChecks {
	return tronBlock{header: h}
}

func (tronChain) logs(_ string, records []byte) ([]Log, [sha256.Size]byte, error) {
	decoded, root, err := tron.DecodeRecords(records)
	if err != nil {
		return nil, root, err
	}
	var logs []Log
	for _, record := range decoded {
		for _, l := range record.Logs {
			logs = append(logs, Log{
				TransactionIndex: record.Index,
				TransactionHash:  record.ID,
				Position:         l.Position,
				Topics:           l.Topics,
				Data:             l.Data,
			})
		}
	}
	return logs, root, nil
}

func (tronChain) proven() bool { return false }

type tronBlock struct {
	header BlockHeader
}

func (b tronBlock) records(_ Asset, records, proof []byte) (uint64, [sha256.Size]byte, error) {
	decoded, root, err := tron.DecodeRecords(records)
	if err != nil {
		return 0, root, err
	}
	if err := tron.VerifyRecords(b.header.TransactionsRoot, decoded, proof); err != nil {
		return 0, root, err
	}
	return uint64(len(decoded)), root, nil
}

func (b tronBlock) capture(_ Asset, proof []byte) (string, error) {
	reading, err := tron.DecodeReading(proof)
	if err != nil {
		return "", err
	}
	return reading.Supply.String(), nil
}
