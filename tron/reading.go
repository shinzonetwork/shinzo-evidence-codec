package tron

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

// Errors for a reading no generator can have made.
var (
	ErrWalletOrder = errors.New("wallets out of order or repeated")
	ErrValueSize   = errors.New("value is missing, negative or over 256 bits")
)

// valueBits is the size of the values a token contract returns.
const valueBits = 256

// Reading is a token's state at the end of a block, as a node reported it: its total supply and the balances of some
// wallets, in base units. Wallets are in ascending address order.
type Reading struct {
	Supply  *big.Int
	Wallets []WalletBalance
}

// WalletBalance is a wallet's balance.
type WalletBalance struct {
	Address common.Address
	Balance *big.Int
}

// Encode returns the RLP encoding of r.
func (r Reading) Encode() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return rlp.EncodeToBytes(r)
}

// DecodeReading parses bytes written by Encode.
func DecodeReading(b []byte) (Reading, error) {
	var r Reading
	if err := rlp.DecodeBytes(b, &r); err != nil {
		return Reading{}, fmt.Errorf("decode reading: %w", err)
	}
	if err := r.check(); err != nil {
		return Reading{}, err
	}
	return r, nil
}

func (r Reading) check() error {
	if !isUint256(r.Supply) {
		return fmt.Errorf("supply: %w", ErrValueSize)
	}
	for i, w := range r.Wallets {
		if i > 0 && bytes.Compare(w.Address[:], r.Wallets[i-1].Address[:]) <= 0 {
			return fmt.Errorf("wallet %s: %w", w.Address, ErrWalletOrder)
		}
		if !isUint256(w.Balance) {
			return fmt.Errorf("wallet %s: %w", w.Address, ErrValueSize)
		}
	}
	return nil
}

func isUint256(v *big.Int) bool {
	return v != nil && v.Sign() >= 0 && v.BitLen() <= valueBits
}
