package rule

import (
	"crypto/sha256"
	"fmt"
	"regexp"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/shinzonetwork/shinzo-evidence-codec/evm"
)

// eip155ID is an EIP-155 chain ID in CAIP-2 form, the reference in base 10 without leading zeros.
var eip155ID = regexp.MustCompile(`^eip155:[1-9][0-9]*$`)

// contractID is a contract address in 40 lower-case hex digits, the form a statement's claims carry. A Tron address is
// without its 0x41 prefix.
var contractID = regexp.MustCompile(`^[0-9a-f]{40}$`)

type evmChain struct {
	id    string
	slots map[string]common.Hash // supply slot by asset ID
}

func newEVM(c Config) (evmChain, error) {
	if !eip155ID.MatchString(c.Chain) {
		return evmChain{}, fmt.Errorf("%w: chain %q is not eip155 with a decimal reference", ErrSettings, c.Chain)
	}
	e := evmChain{id: c.Chain, slots: make(map[string]common.Hash, len(c.Assets))}
	for _, a := range c.Assets {
		if !contractID.MatchString(a.ID) {
			return evmChain{}, fmt.Errorf("%w: asset %q is not 40 lower-case hex digits", ErrSettings, a.ID)
		}
		slot, err := evm.ParseStorageKey(a.SupplySlot)
		if err != nil {
			return evmChain{}, fmt.Errorf("%w: asset %s: %w", ErrSettings, a.ID, err)
		}
		e.slots[a.ID] = common.Hash(slot)
	}
	return e, nil
}

func (e evmChain) header(raw []byte) (BlockHeader, error) {
	h, err := evm.HeaderFromRaw(raw)
	if err != nil {
		return BlockHeader{}, err
	}
	ms, err := evm.BlockTime(e.id, h)
	if err != nil {
		return BlockHeader{}, err
	}
	return BlockHeader{
		Number: h.Number, ParentNumber: h.Number - 1, Hash: h.Hash, ParentHash: h.ParentHash, Time: ms,
		TransactionsRoot: h.TransactionsRoot, ReceiptsRoot: h.ReceiptsRoot, StateRoot: h.StateRoot,
	}, nil
}

func (e evmChain) formatHash(h common.Hash) string { return h.Hex() }

func (e evmChain) block(h BlockHeader) blockChecks {
	return evmBlock{header: h, slots: e.slots}
}

func (e evmChain) logs(asset string, records []byte) ([]Log, [sha256.Size]byte, error) {
	decoded, root, err := evm.DecodeRecords(records)
	if err != nil {
		return nil, root, err
	}
	contract := common.HexToAddress(asset)
	var logs []Log
	for _, record := range decoded {
		var receipt types.Receipt
		if err := receipt.UnmarshalBinary(record.Receipt); err != nil {
			return nil, root, fmt.Errorf("receipt %d: %w", record.Index, err)
		}
		for position, l := range receipt.Logs {
			if l.Address != contract {
				continue
			}
			logs = append(logs, Log{
				TransactionIndex: record.Index,
				TransactionHash:  crypto.Keccak256Hash(record.Transaction),
				Position:         uint64(position),
				Topics:           l.Topics,
				Data:             l.Data,
			})
		}
	}
	return logs, root, nil
}

func (e evmChain) proven() bool { return true }

type evmBlock struct {
	header BlockHeader
	slots  map[string]common.Hash
}

func (b evmBlock) records(_ Asset, records, proof []byte) (uint64, [sha256.Size]byte, error) {
	decoded, root, err := evm.DecodeRecords(records)
	if err != nil {
		return 0, root, err
	}
	if err := evm.VerifyRecords(b.header.ReceiptsRoot, b.header.TransactionsRoot, decoded, proof); err != nil {
		return 0, root, err
	}
	return uint64(len(decoded)), root, nil
}

func (b evmBlock) capture(asset Asset, proof []byte) (string, error) {
	value, err := evm.VerifyStateCapture(b.header.StateRoot, common.HexToAddress(asset.ID), b.slots[asset.ID], proof)
	if err != nil {
		return "", err
	}
	return value.String(), nil
}
