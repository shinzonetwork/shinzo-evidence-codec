package evm

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// Errors returned by VerifyStateCapture and VerifyStorage, besides ErrProof.
var (
	ErrAccountNotInState = errors.New("account does not exist in the proven state")
	ErrSlotNotProven     = errors.New("proof has no entry for the slot")
)

// AccountProof is an eth_getProof answer (EIP-1186) for one account and some of its storage slots.
type AccountProof struct {
	AccountProof []hexutil.Bytes `json:"accountProof"`
	StorageProof []StorageProof  `json:"storageProof"`
}

// StorageProof is the proof of one storage slot within an AccountProof.
type StorageProof struct {
	Key   StorageKey      `json:"key"`
	Proof []hexutil.Bytes `json:"proof"`
}

// StorageKey is a slot as eth_getProof echoes it: 32 bytes when the request gave 32 bytes, otherwise a quantity such as
// "0x35" (internal/ethapi/api.go:424-433 @ go-ethereum v1.17.10).
type StorageKey common.Hash

// UnmarshalJSON reads a JSON string with ParseStorageKey.
func (k *StorageKey) UnmarshalJSON(input []byte) error {
	var s string
	if err := json.Unmarshal(input, &s); err != nil {
		return err
	}
	key, err := ParseStorageKey(s)
	if err != nil {
		return err
	}
	*k = key
	return nil
}

// ParseStorageKey accepts a 0x-prefixed hex string of up to 32 bytes and left-pads it.
func ParseStorageKey(s string) (StorageKey, error) {
	digits, ok := strings.CutPrefix(s, "0x")
	if !ok || digits == "" {
		return StorageKey{}, fmt.Errorf("storage key %q: not a 0x-prefixed hex string", s)
	}
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}
	b, err := hex.DecodeString(digits)
	if err != nil {
		return StorageKey{}, fmt.Errorf("storage key %q: %w", s, err)
	}
	if len(b) > common.HashLength {
		return StorageKey{}, fmt.Errorf("storage key %q: longer than 32 bytes", s)
	}
	return StorageKey(common.BytesToHash(b)), nil
}

// stateProof is the RLP form of a state proof: the account nodes, then each slot with its storage nodes.
type stateProof struct {
	Account [][]byte
	Storage []slotProof
}

type slotProof struct {
	Slot  common.Hash
	Nodes [][]byte
}

// EncodeStateProof returns the state proof for an eth_getProof answer, keeping its node and slot order.
func EncodeStateProof(p AccountProof) ([]byte, error) {
	sp := stateProof{Account: nodeBytes(p.AccountProof), Storage: make([]slotProof, len(p.StorageProof))}
	for i, s := range p.StorageProof {
		sp.Storage[i] = slotProof{Slot: common.Hash(s.Key), Nodes: nodeBytes(s.Proof)}
	}
	return rlp.EncodeToBytes(sp)
}

// MergeStateProofs joins proofs from EncodeStateProof of one account at one state root, each of some of its slots, into
// one proof of all their slots. Their account nodes must be the same, as they are for one account at one root. It
// refuses an empty list.
func MergeStateProofs(proofs [][]byte) ([]byte, error) {
	if len(proofs) == 0 {
		return nil, fmt.Errorf("%w: no proofs to merge", ErrProof)
	}
	var merged stateProof
	for i, proof := range proofs {
		var sp stateProof
		if err := rlp.DecodeBytes(proof, &sp); err != nil {
			return nil, fmt.Errorf("proof %d: %w: %w", i, ErrProof, err)
		}
		if i == 0 {
			merged.Account = sp.Account
		} else if !slices.EqualFunc(sp.Account, merged.Account, bytes.Equal) {
			return nil, fmt.Errorf("proof %d: %w: its account nodes are not the first proof's", i, ErrProof)
		}
		merged.Storage = append(merged.Storage, sp.Storage...)
	}
	return rlp.EncodeToBytes(merged)
}

// VerifyStateCapture is VerifyStorage for one slot.
func VerifyStateCapture(stateRoot common.Hash, contract common.Address, slot common.Hash, proof []byte) (*big.Int, error) {
	values, err := VerifyStorage(stateRoot, contract, []common.Hash{slot}, proof)
	if err != nil {
		return nil, err
	}
	return values[0], nil
}

// VerifyStorage checks a proof from EncodeStateProof against stateRoot and returns the values of contract's storage
// slots, in the order of slots. The proof's entries supply only the nodes; a slot absent from storage is proven to hold
// zero. It decodes the proof and proves the account once for all of slots, and fails if any slot fails.
func VerifyStorage(stateRoot common.Hash, contract common.Address, slots []common.Hash, proof []byte) ([]*big.Int, error) {
	var sp stateProof
	if err := rlp.DecodeBytes(proof, &sp); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProof, err)
	}
	// If the proof lists a slot twice, the first entry counts.
	nodes := make(map[common.Hash][][]byte, len(sp.Storage))
	for _, s := range sp.Storage {
		if _, ok := nodes[s.Slot]; !ok {
			nodes[s.Slot] = s.Nodes
		}
	}
	for _, slot := range slots {
		if _, ok := nodes[slot]; !ok {
			return nil, fmt.Errorf("slot %s: %w", slot, ErrSlotNotProven)
		}
	}
	account, err := provenAccount(stateRoot, contract, sp.Account)
	if err != nil {
		return nil, err
	}
	values := make([]*big.Int, len(slots))
	for i := range values {
		values[i] = new(big.Int)
	}
	// Nodes send no storage nodes for an account with empty storage (internal/ethapi/api.go:413-436 @ go-ethereum v1.17.10).
	if account.Root == types.EmptyRootHash {
		return values, nil
	}
	for i, slot := range slots {
		valueRLP, err := trie.VerifyProof(account.Root, crypto.Keccak256(slot.Bytes()), proofSet(nodes[slot]))
		if err != nil {
			return nil, fmt.Errorf("slot %s: %w: %w", slot, ErrProof, err)
		}
		if valueRLP == nil {
			continue
		}
		var content []byte
		if err := rlp.DecodeBytes(valueRLP, &content); err != nil {
			return nil, fmt.Errorf("slot %s: %w: %w", slot, ErrProof, err)
		}
		values[i].SetBytes(content)
	}
	return values, nil
}

// VerifyAccountBalance checks a proof from EncodeStateProof against stateRoot and returns account's native balance in
// the chain's smallest unit. An account absent from the state is proven to hold zero.
func VerifyAccountBalance(stateRoot common.Hash, account common.Address, proof []byte) (*big.Int, error) {
	var sp stateProof
	if err := rlp.DecodeBytes(proof, &sp); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProof, err)
	}
	a, err := provenAccount(stateRoot, account, sp.Account)
	if errors.Is(err, ErrAccountNotInState) {
		return new(big.Int), nil
	}
	if err != nil {
		return nil, err
	}
	return a.Balance.ToBig(), nil
}

// provenAccount returns account's state record from a proof's account nodes, or ErrAccountNotInState when the nodes
// prove the account is absent.
func provenAccount(stateRoot common.Hash, account common.Address, nodes [][]byte) (types.StateAccount, error) {
	accountRLP, err := trie.VerifyProof(stateRoot, crypto.Keccak256(account.Bytes()), proofSet(nodes))
	if err != nil {
		return types.StateAccount{}, fmt.Errorf("account %s: %w: %w", account, ErrProof, err)
	}
	if accountRLP == nil {
		return types.StateAccount{}, fmt.Errorf("account %s: %w", account, ErrAccountNotInState)
	}
	var a types.StateAccount
	if err := rlp.DecodeBytes(accountRLP, &a); err != nil {
		return types.StateAccount{}, fmt.Errorf("account %s: %w: %w", account, ErrProof, err)
	}
	return a, nil
}

func nodeBytes(nodes []hexutil.Bytes) [][]byte {
	b := make([][]byte, len(nodes))
	for i, n := range nodes {
		b[i] = n
	}
	return b
}
