package solana

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/mr-tron/base58"
)

const tokenProgram = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

// These tests write tags and authority types as the numbers instruction.rs gives them, so that a constant with the
// wrong number fails them.
func TestDecodeInstructionTags(t *testing.T) {
	t.Parallel()
	accounts, data := make([][32]byte, 4), make([]byte, 64)
	var known []byte
	for tag := range byte(255) {
		data[0] = tag
		_, err := DecodeInstruction(accounts, data)
		switch {
		case err == nil:
			known = append(known, tag)
		case !errors.Is(err, ErrUnknownInstruction):
			t.Errorf("tag %d: DecodeInstruction = %v, want nil or ErrUnknownInstruction", tag, err)
		}
	}
	var want []byte
	for tag := range byte(25) {
		want = append(want, tag)
	}
	want = append(want, 38, 45)
	if !slices.Equal(known, want) {
		t.Errorf("DecodeInstruction knows tags %v, want %v", known, want)
	}
}

func TestDecodeInstruction(t *testing.T) {
	t.Parallel()
	a, b, c, d, e := [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, [32]byte{5}
	amount := binary.LittleEndian.AppendUint64(nil, 2_500_000)
	holder := [32]byte{9}
	cases := []struct {
		name     string
		accounts [][32]byte
		data     []byte
		want     []Operation
		wantErr  error
	}{
		{
			"Transfer",
			[][32]byte{a, b, c},
			slices.Concat([]byte{3}, amount),
			[]Operation{{Kind: Transfer, Source: a, Destination: b, Amount: 2_500_000}},
			nil,
		},
		{
			"TransferChecked",
			[][32]byte{a, b, c, d},
			slices.Concat([]byte{12}, amount, []byte{6}),
			[]Operation{{Kind: Transfer, Source: a, Mint: b, Destination: c, Amount: 2_500_000}},
			nil,
		},
		{
			"MintTo",
			[][32]byte{a, b, c},
			slices.Concat([]byte{7}, amount),
			[]Operation{{Kind: MintTo, Mint: a, Destination: b, Amount: 2_500_000}},
			nil,
		},
		{
			"BurnChecked",
			[][32]byte{a, b, c},
			slices.Concat([]byte{15}, amount, []byte{6}),
			[]Operation{{Kind: Burn, Source: a, Mint: b, Amount: 2_500_000}},
			nil,
		},
		{"ThawAccount", [][32]byte{a, b, c}, []byte{11}, []Operation{{Kind: Thaw, Account: a, Mint: b}}, nil},
		{"InitializeAccount", [][32]byte{a, b, c, d}, []byte{1}, []Operation{{Kind: InitializeAccount, Account: a, Mint: b}}, nil},
		{
			"InitializeAccount2",
			[][32]byte{a, b, c},
			slices.Concat([]byte{16}, holder[:]),
			[]Operation{{Kind: InitializeAccount, Account: a, Mint: b}},
			nil,
		},
		{
			"InitializeAccount3",
			[][32]byte{a, b},
			slices.Concat([]byte{18}, holder[:]),
			[]Operation{{Kind: InitializeAccount, Account: a, Mint: b}},
			nil,
		},
		{
			"SetAuthority to a new holder",
			[][32]byte{a, b},
			slices.Concat([]byte{6, 1, 1}, holder[:]),
			[]Operation{{Kind: SetAuthority, Account: a, AuthorityType: AuthorityFreezeAccount, Authority: b, NewAuthority: &holder}},
			nil,
		},
		{
			"SetAuthority to no one",
			[][32]byte{a, b},
			[]byte{6, 0, 0},
			[]Operation{{Kind: SetAuthority, Account: a, AuthorityType: AuthorityMintTokens, Authority: b}},
			nil,
		},
		{
			"data past the amount",
			[][32]byte{a, b, c},
			slices.Concat([]byte{3}, amount, []byte{7, 7}),
			[]Operation{{Kind: Transfer, Source: a, Destination: b, Amount: 2_500_000}},
			nil,
		},
		{
			"a batch with an account left over",
			[][32]byte{a, b, c, d, e, a, b},
			slices.Concat([]byte{255, 3, 9, 3}, amount, []byte{3, 1, 9}),
			[]Operation{{Kind: Transfer, Source: a, Destination: b, Amount: 2_500_000}, {Kind: Other}},
			nil,
		},
		{
			"a batch of a transfer and a new owner for another account",
			[][32]byte{a, b, c, d, e},
			slices.Concat([]byte{255, 3, 9, 3}, amount, []byte{2, 35, 6, 2, 1}, holder[:]),
			[]Operation{
				{Kind: Transfer, Source: a, Destination: b, Amount: 2_500_000},
				{Kind: SetAuthority, Account: d, AuthorityType: AuthorityAccountOwner, Authority: e, NewAuthority: &holder},
			},
			nil,
		},
		{"no data", [][32]byte{a}, nil, nil, ErrMalformedInstruction},
		{"an amount one byte short", [][32]byte{a, b, c}, slices.Concat([]byte{3}, amount[:7]), nil, ErrMalformedInstruction},
		{"TransferChecked naming two accounts", [][32]byte{a, b}, slices.Concat([]byte{12}, amount, []byte{6}), nil, ErrMalformedInstruction},
		{"InitializeAccount3 naming one account", [][32]byte{a}, slices.Concat([]byte{18}, holder[:]), nil, ErrMalformedInstruction},
		{"SetAuthority naming one account", [][32]byte{a}, []byte{6, 0, 0}, nil, ErrMalformedInstruction},
		{"an authority type above 3", [][32]byte{a, b}, []byte{6, 4, 0}, nil, ErrMalformedInstruction},
		{"a new holder without its key", [][32]byte{a, b}, slices.Concat([]byte{6, 0, 1}, holder[:31]), nil, ErrMalformedInstruction},
		{"a new authority flag of 2", [][32]byte{a, b}, slices.Concat([]byte{6, 0, 2}, holder[:]), nil, ErrMalformedInstruction},
		{"an empty batch", [][32]byte{a}, []byte{255}, nil, ErrMalformedInstruction},
		{"a batch part without data", [][32]byte{a}, []byte{255, 0, 0}, nil, ErrMalformedInstruction},
		{"a batch part longer than the batch", [][32]byte{a, b, c}, []byte{255, 3, 9, 3}, nil, ErrMalformedInstruction},
		{"a batch part naming more accounts than given", [][32]byte{a, b}, slices.Concat([]byte{255, 3, 9, 3}, amount), nil, ErrMalformedInstruction},
		{"a batch in a batch", [][32]byte{a}, []byte{255, 0, 2, 255, 0}, nil, ErrMalformedInstruction},
		{"a batch part with an unknown tag", [][32]byte{a}, []byte{255, 0, 1, 25}, nil, ErrUnknownInstruction},
	}
	for _, tc := range cases {
		got, err := DecodeInstruction(tc.accounts, tc.data)
		if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: DecodeInstruction = %+v, %v; want %+v, %v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

// For transactions of Solana mainnet, the operations decoded from the token-program instructions account for every
// change in the token balances, and all the token accounts an operation names belong to one mint: the operation's Mint
// when it names one.
func TestDecodeInstructionMainnet(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		file  string
		kinds []Kind // of the operations, in the order they ran
	}{
		{"MintToChecked of USDT into its Treasury, slot 415143120", "mint", []Kind{MintTo}},
		{"a holder burning its last USDT with BurnChecked and closing its accounts, slot 483156674", "burn", []Kind{Other, Burn, Other}},
		{"TransferChecked of USDT out of the Treasury, slot 480456855", "transfer", []Kind{Transfer}},
		{"FreezeAccount of a USDT account, slot 473789999", "freeze", []Kind{Freeze}},
		{"a batch of a USDT and a wrapped SOL transfer, then four transfers, slot 483147812", "batch", slices.Repeat([]Kind{Transfer}, 6)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tx := loadTransaction(t, tc.file)
			unexplained := maps.Clone(tx.changes)
			var kinds []Kind
			for _, ix := range tx.instructions {
				ops, err := DecodeInstruction(ix.Accounts, ix.Data)
				if err != nil {
					t.Fatalf("instruction %d.%d: %v", ix.Outer, ix.Inner, err)
				}
				for _, op := range ops {
					kinds = append(kinds, op.Kind)
					var named [][32]byte
					amount := int64(op.Amount)
					switch op.Kind {
					case Transfer:
						named = [][32]byte{op.Source, op.Destination}
						unexplained[op.Source] += amount
						unexplained[op.Destination] -= amount
					case MintTo:
						named = [][32]byte{op.Destination}
						unexplained[op.Destination] -= amount
					case Burn:
						named = [][32]byte{op.Source}
						unexplained[op.Source] += amount
					case Freeze, Thaw:
						named = [][32]byte{op.Account}
					case Other, SetAuthority, InitializeAccount:
					}
					mint := op.Mint
					if mint == ([32]byte{}) && len(named) > 0 {
						mint = tx.mints[named[0]]
					}
					for _, account := range named {
						if got, ok := tx.mints[account]; !ok || got != mint {
							t.Errorf("instruction %d.%d names %s, which is not an account of mint %s", ix.Outer, ix.Inner, base58.Encode(account[:]), base58.Encode(mint[:]))
						}
					}
				}
			}
			if !slices.Equal(kinds, tc.kinds) {
				t.Errorf("operations of kinds %v, want %v", kinds, tc.kinds)
			}
			for account, left := range unexplained {
				if left != 0 {
					t.Errorf("%s: balance change and decoded operations differ by %d", base58.Encode(account[:]), left)
				}
			}
		})
	}
}

// tokenTransaction is a transaction's token-program instructions, in the order they ran, and the mint and balance
// change of every token account in its token balances.
type tokenTransaction struct {
	instructions []Instruction
	mints        map[[32]byte][32]byte
	changes      map[[32]byte]int64
}

type rpcInstruction struct {
	ProgramIDIndex int    `json:"programIdIndex"`
	Accounts       []int  `json:"accounts"`
	Data           string `json:"data"`
}

type rpcTokenBalance struct {
	AccountIndex  int    `json:"accountIndex"`
	Mint          string `json:"mint"`
	UITokenAmount struct {
		Amount string `json:"amount"`
	} `json:"uiTokenAmount"`
}

// loadTransaction reads testdata/name.json, a transaction as a node's getTransaction returned it in the json encoding.
func loadTransaction(t *testing.T, name string) tokenTransaction {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Result struct {
			Transaction struct {
				Message struct {
					AccountKeys  []string         `json:"accountKeys"`
					Instructions []rpcInstruction `json:"instructions"`
				} `json:"message"`
			} `json:"transaction"`
			Meta struct {
				LoadedAddresses struct {
					Writable []string `json:"writable"`
					Readonly []string `json:"readonly"`
				} `json:"loadedAddresses"`
				InnerInstructions []struct {
					Index        int              `json:"index"`
					Instructions []rpcInstruction `json:"instructions"`
				} `json:"innerInstructions"`
				PreTokenBalances  []rpcTokenBalance `json:"preTokenBalances"`
				PostTokenBalances []rpcTokenBalance `json:"postTokenBalances"`
			} `json:"meta"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &answer); err != nil {
		t.Fatal(err)
	}
	message, meta := answer.Result.Transaction.Message, answer.Result.Meta
	// Keys loaded from lookup tables follow the message's own, writable before read-only.
	keys := slices.Concat(message.AccountKeys, meta.LoadedAddresses.Writable, meta.LoadedAddresses.Readonly)
	invoked := make(map[int][]rpcInstruction)
	for _, inner := range meta.InnerInstructions {
		invoked[inner.Index] = inner.Instructions
	}
	tx := tokenTransaction{mints: make(map[[32]byte][32]byte), changes: make(map[[32]byte]int64)}
	add := func(outer, inner int, ix rpcInstruction) {
		if keys[ix.ProgramIDIndex] != tokenProgram {
			return
		}
		accounts := make([][32]byte, len(ix.Accounts))
		for i, index := range ix.Accounts {
			accounts[i] = decodeKey(t, keys[index])
		}
		data, err := base58.Decode(ix.Data)
		if err != nil {
			t.Fatal(err)
		}
		tx.instructions = append(tx.instructions, Instruction{Outer: uint64(outer), Inner: uint64(inner), Accounts: accounts, Data: data})
	}
	for i, ix := range message.Instructions {
		add(i, 0, ix)
		for k, inv := range invoked[i] {
			add(i, k+1, inv)
		}
	}
	addBalances := func(balances []rpcTokenBalance, sign int64) {
		for _, balance := range balances {
			amount, err := strconv.ParseInt(balance.UITokenAmount.Amount, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			account := decodeKey(t, keys[balance.AccountIndex])
			tx.mints[account] = decodeKey(t, balance.Mint)
			tx.changes[account] += sign * amount
		}
	}
	addBalances(meta.PreTokenBalances, -1)
	addBalances(meta.PostTokenBalances, 1)
	return tx
}

func decodeKey(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := base58.Decode(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("%q is not a base58 key: %v", s, err)
	}
	return [32]byte(b)
}
