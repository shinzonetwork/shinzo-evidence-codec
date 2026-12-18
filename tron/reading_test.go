package tron

import (
	"errors"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestReading(t *testing.T) {
	t.Parallel()
	low := WalletBalance{Address: common.HexToAddress("0x0a"), Balance: big.NewInt(5)}
	high := WalletBalance{Address: common.HexToAddress("0x0b"), Balance: new(big.Int)}
	supply := big.NewInt(94_205_844_856_303_527)
	highest := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	tooHigh := new(big.Int).Lsh(big.NewInt(1), 256)
	cases := []struct {
		name    string
		supply  *big.Int
		wallets []WalletBalance
		wantErr error
	}{
		{"no wallets", supply, []WalletBalance{}, nil},
		{"two wallets", supply, []WalletBalance{low, high}, nil},
		{"descending", supply, []WalletBalance{high, low}, ErrWalletOrder},
		{"repeated", supply, []WalletBalance{low, low}, ErrWalletOrder},
		{"the highest values", highest, []WalletBalance{{Address: low.Address, Balance: highest}}, nil},
		{"a supply over 256 bits", tooHigh, []WalletBalance{}, ErrValueSize},
		{"a balance over 256 bits", supply, []WalletBalance{{Address: low.Address, Balance: tooHigh}}, ErrValueSize},
	}
	for _, tc := range cases {
		r := Reading{Supply: tc.supply, Wallets: tc.wallets}
		if _, err := r.Encode(); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: Encode = %v, want %v", tc.name, err, tc.wantErr)
		}
		encoded, err := rlp.EncodeToBytes(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeReading(encoded)
		if !errors.Is(err, tc.wantErr) || (err == nil && !reflect.DeepEqual(got, r)) {
			t.Errorf("%s: DecodeReading = %+v, %v; want %+v, %v", tc.name, got, err, r, tc.wantErr)
		}
	}
	// Decoding never produces a nil or negative value, so these cases only go through Encode.
	for name, r := range map[string]Reading{
		"no supply":          {},
		"a negative balance": {Supply: supply, Wallets: []WalletBalance{{Address: low.Address, Balance: big.NewInt(-1)}}},
	} {
		if _, err := r.Encode(); !errors.Is(err, ErrValueSize) {
			t.Errorf("%s: Encode = %v, want ErrValueSize", name, err)
		}
	}
	if _, err := DecodeReading([]byte{0x01}); err == nil {
		t.Error("DecodeReading accepted bytes that are not a reading")
	}
}
