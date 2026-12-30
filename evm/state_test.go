package evm

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// stateFixture is an eth_getProof answer for USD1's total supply and owner balance, with both values read by eth_call at
// the same block. The files come from shinzo-evidence evm/testdata at 5d43e1a.
type stateFixture struct {
	StateRoot           common.Hash    `json:"stateRoot"`
	Contract            common.Address `json:"contract"`
	SupplySlot          common.Hash    `json:"supplySlot"`
	OwnerBalanceSlot    common.Hash    `json:"ownerBalanceSlot"`
	EthCallTotalSupply  hexutil.Bytes  `json:"ethCallTotalSupply"`
	EthCallOwnerBalance hexutil.Bytes  `json:"ethCallOwnerBalance"`
	Proof               AccountProof   `json:"proof"`
}

// The expected bytes are written by hand, so a layout mistake shared by EncodeStateProof and VerifyStateCapture still
// fails.
func TestEncodeStateProof(t *testing.T) {
	t.Parallel()
	p := AccountProof{
		AccountProof: []hexutil.Bytes{{0x01}, {0x02, 0x03}},
		StorageProof: []StorageProof{{Key: StorageKey(common.HexToHash("0x35")), Proof: []hexutil.Bytes{{0x04}}}},
	}
	want := hexBytes(t, "ea"+"c401820203"+"e4"+"e3"+"a0"+strings.Repeat("00", 31)+"35"+"c104")
	got, err := EncodeStateProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeStateProof =\n%x\nwant\n%x", got, want)
	}
}

// The owner holds nothing, so its slot is absent from storage and the proof shows it holds zero.
func TestVerifyStateCapture(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ethereum-usd1-proof.json", "bsc-usd1-proof.json"} {
		f := loadStateFixture(t, name)
		proof, err := EncodeStateProof(f.Proof)
		if err != nil {
			t.Fatal(err)
		}
		for slot, want := range map[common.Hash]hexutil.Bytes{f.SupplySlot: f.EthCallTotalSupply, f.OwnerBalanceSlot: f.EthCallOwnerBalance} {
			got, err := VerifyStateCapture(f.StateRoot, f.Contract, slot, proof)
			if err != nil {
				t.Fatalf("%s slot %s: %v", name, slot, err)
			}
			if got.Cmp(new(big.Int).SetBytes(want)) != 0 {
				t.Errorf("%s slot %s = %s, eth_call says %s", name, slot, got, new(big.Int).SetBytes(want))
			}
		}
	}
}

func TestVerifyStateCaptureRejects(t *testing.T) {
	t.Parallel()
	f := loadStateFixture(t, "ethereum-usd1-proof.json")
	otherRoot := loadStateFixture(t, "bsc-usd1-proof.json").StateRoot
	cases := []struct {
		name      string
		alter     func(p *AccountProof)
		stateRoot common.Hash
		slot      common.Hash
		wantErr   error
	}{
		{"slot without an entry", func(*AccountProof) {}, f.StateRoot, common.HexToHash("0x34"), ErrSlotNotProven},
		{"another state root", func(*AccountProof) {}, otherRoot, f.SupplySlot, ErrProof},
		{"account node dropped", func(p *AccountProof) { p.AccountProof = p.AccountProof[:len(p.AccountProof)-1] }, f.StateRoot, f.SupplySlot, ErrProof},
		{"storage node dropped", func(p *AccountProof) {
			nodes := p.StorageProof[0].Proof
			p.StorageProof[0].Proof = nodes[:len(nodes)-1]
		}, f.StateRoot, f.SupplySlot, ErrProof},
	}
	for _, tc := range cases {
		p := loadStateFixture(t, "ethereum-usd1-proof.json").Proof
		tc.alter(&p)
		proof, err := EncodeStateProof(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyStateCapture(tc.stateRoot, f.Contract, tc.slot, proof); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: VerifyStateCapture = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}

// The account is the zero address, which exists and has no storage. The slot was requested as the quantity "0x35", so
// the node echoed it in that form.
func TestVerifyStateCaptureEmptyStorage(t *testing.T) {
	t.Parallel()
	f := loadAccountFixture(t, "ethereum-empty-storage-proof.json")
	proof, err := EncodeStateProof(f.Proof)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyStateCapture(f.StateRoot, f.Account, common.HexToHash("0x35"), proof)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sign() != 0 {
		t.Fatalf("VerifyStateCapture = %s, want 0", got)
	}
}

// The values come back in the order the slots are asked for, and a failure at any slot fails the call. The fixture
// proves the supply slot first.
func TestVerifyStorage(t *testing.T) {
	t.Parallel()
	f := loadStateFixture(t, "ethereum-usd1-proof.json")
	supply, balance := new(big.Int).SetBytes(f.EthCallTotalSupply), new(big.Int).SetBytes(f.EthCallOwnerBalance)
	dropSupplyNode := func(p *AccountProof) {
		nodes := p.StorageProof[0].Proof
		p.StorageProof[0].Proof = nodes[:len(nodes)-1]
	}
	cases := []struct {
		name    string
		alter   func(p *AccountProof)
		slots   []common.Hash
		want    []*big.Int
		wantErr error
	}{
		{"in proof order", func(*AccountProof) {}, []common.Hash{f.SupplySlot, f.OwnerBalanceSlot}, []*big.Int{supply, balance}, nil},
		{"reversed", func(*AccountProof) {}, []common.Hash{f.OwnerBalanceSlot, f.SupplySlot}, []*big.Int{balance, supply}, nil},
		{"last slot without an entry", func(*AccountProof) {}, []common.Hash{f.SupplySlot, common.HexToHash("0x34")}, nil, ErrSlotNotProven},
		{"last slot's node dropped", dropSupplyNode, []common.Hash{f.OwnerBalanceSlot, f.SupplySlot}, nil, ErrProof},
	}
	for _, tc := range cases {
		p := loadStateFixture(t, "ethereum-usd1-proof.json").Proof
		tc.alter(&p)
		proof, err := EncodeStateProof(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifyStorage(f.StateRoot, f.Contract, tc.slots, proof)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: VerifyStorage = %v, want %v", tc.name, err, tc.wantErr)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: VerifyStorage returned %d values, want %d", tc.name, len(got), len(tc.want))
			continue
		}
		for i := range got {
			if got[i].Cmp(tc.want[i]) != 0 {
				t.Errorf("%s: value %d = %s, want %s", tc.name, i, got[i], tc.want[i])
			}
		}
	}
}

// Both fixtures are from Ethereum block 26377355, where eth_getBalance answered 0x2ff7101b77259c1d7e1 for the zero
// address. The other is a random address that is not in the state at that block.
func TestVerifyAccountBalance(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file   string
		want   string
		absent bool
	}{
		{"ethereum-empty-storage-proof.json", "0x2ff7101b77259c1d7e1", false},
		{"ethereum-absent-account-proof.json", "0x0", true},
	} {
		f := loadAccountFixture(t, tc.file)
		proof, err := EncodeStateProof(f.Proof)
		if err != nil {
			t.Fatal(err)
		}
		_, err = provenAccount(f.StateRoot, f.Account, nodeBytes(f.Proof.AccountProof))
		if absent := errors.Is(err, ErrAccountNotInState); absent != tc.absent {
			t.Fatalf("%s: account absent = %t, want %t (%v)", tc.file, absent, tc.absent, err)
		}
		got, err := VerifyAccountBalance(f.StateRoot, f.Account, proof)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if want := hexutil.MustDecodeBig(tc.want); got.Cmp(want) != 0 {
			t.Errorf("%s: VerifyAccountBalance = %s, want %s", tc.file, got, want)
		}
	}
}

// A proof that an account is absent must not prove a zero balance unless it checks out against the state root.
func TestVerifyAccountBalanceRejects(t *testing.T) {
	t.Parallel()
	f := loadAccountFixture(t, "ethereum-absent-account-proof.json")
	otherRoot := loadStateFixture(t, "ethereum-usd1-proof.json").StateRoot
	cases := []struct {
		name      string
		alter     func(p *AccountProof)
		stateRoot common.Hash
	}{
		{"another state root", func(*AccountProof) {}, otherRoot},
		{"account node dropped", func(p *AccountProof) { p.AccountProof = p.AccountProof[:len(p.AccountProof)-1] }, f.StateRoot},
	}
	for _, tc := range cases {
		p := loadAccountFixture(t, "ethereum-absent-account-proof.json").Proof
		tc.alter(&p)
		proof, err := EncodeStateProof(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAccountBalance(tc.stateRoot, f.Account, proof); !errors.Is(err, ErrProof) {
			t.Errorf("%s: VerifyAccountBalance = %v, want %v", tc.name, err, ErrProof)
		}
	}
}

func TestStorageKeyUnmarshal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input   string
		want    common.Hash
		wantErr bool
	}{
		{`"0x35"`, common.HexToHash("0x35"), false},
		{`"0x5"`, common.HexToHash("0x05"), false},
		{`"0x` + strings.Repeat("00", 31) + `35"`, common.HexToHash("0x35"), false},
		{`"0x` + strings.Repeat("00", 32) + `35"`, common.Hash{}, true},
		{`"35"`, common.Hash{}, true},
		{`"0x"`, common.Hash{}, true},
	}
	for _, tc := range cases {
		var k StorageKey
		err := json.Unmarshal([]byte(tc.input), &k)
		if (err != nil) != tc.wantErr || common.Hash(k) != tc.want {
			t.Errorf("Unmarshal(%s) = %s, %v, want %s, error %v", tc.input, common.Hash(k), err, tc.want, tc.wantErr)
		}
	}
}

// accountFixture is an eth_getProof answer for one account, and the state root of its block.
type accountFixture struct {
	StateRoot common.Hash    `json:"stateRoot"`
	Account   common.Address `json:"account"`
	Proof     AccountProof   `json:"proof"`
}

func loadAccountFixture(t *testing.T, name string) accountFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var f accountFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func loadStateFixture(t *testing.T, name string) stateFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var f stateFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// A proof of each of two slots, merged, proves both. Proofs whose account nodes differ are not of one account at one
// root, and are refused. So is an empty list.
func TestMergeStateProofs(t *testing.T) {
	t.Parallel()
	f := loadStateFixture(t, "ethereum-usd1-proof.json")
	supply, balance := new(big.Int).SetBytes(f.EthCallTotalSupply), new(big.Int).SetBytes(f.EthCallOwnerBalance)
	slotProofs := func(alterSecond func(*AccountProof)) [][]byte {
		var proofs [][]byte
		for i := range f.Proof.StorageProof {
			p := AccountProof{AccountProof: f.Proof.AccountProof, StorageProof: f.Proof.StorageProof[i : i+1]}
			if i == 1 {
				alterSecond(&p)
			}
			proof, err := EncodeStateProof(p)
			if err != nil {
				t.Fatal(err)
			}
			proofs = append(proofs, proof)
		}
		return proofs
	}
	dropAccountNode := func(p *AccountProof) { p.AccountProof = p.AccountProof[:len(p.AccountProof)-1] }

	merged, err := MergeStateProofs(slotProofs(func(*AccountProof) {}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyStorage(f.StateRoot, f.Contract, []common.Hash{f.OwnerBalanceSlot, f.SupplySlot}, merged)
	if err != nil || got[0].Cmp(balance) != 0 || got[1].Cmp(supply) != 0 {
		t.Errorf("VerifyStorage of the merged proof = %v, %v, want %s and %s", got, err, balance, supply)
	}
	if _, err := MergeStateProofs(slotProofs(dropAccountNode)); !errors.Is(err, ErrProof) {
		t.Errorf("MergeStateProofs with other account nodes = %v, want %v", err, ErrProof)
	}
	if _, err := MergeStateProofs(nil); !errors.Is(err, ErrProof) {
		t.Errorf("MergeStateProofs of no proofs = %v, want %v", err, ErrProof)
	}
}
