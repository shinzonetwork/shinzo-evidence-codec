package statement

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func testBalances() Balances {
	return Balances{
		Chain:        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
		Token:        "t1",
		Number:       7,
		Hash:         "0xaa",
		ParentHash:   "0xbb",
		Supply:       "1000",
		Authorities:  []Authority{{Role: RoleFreezeAuthority, Address: "c3"}},
		Owners:       []string{"o1", "o2"},
		LookupNumber: 6,
		Accounts:     []Account{{Address: "a1", Owner: "o1", Balance: "5", Frozen: true}, {Address: "b2", Balance: "0"}},
	}
}

// The expected bytes are written by hand, so a layout mistake shared by Encode and DecodeBalances still fails.
func TestEncodeBalances(t *testing.T) {
	t.Parallel()
	str := func(s string) string { return hex.EncodeToString([]byte(s)) }
	want, err := hex.DecodeString(strings.Join([]string{
		"0011", str("SHINZO/BALANCE/v1"),
		"0027", str("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
		"0002", str("t1"),
		"0000000000000007",
		"0004", str("0xaa"),
		"0004", str("0xbb"),
		"0004", str("1000"),
		"0000000000000001",
		"000f", str("freezeAuthority"), "0002", str("c3"),
		"0000000000000002",
		"0002", str("o1"), "0002", str("o2"),
		"0000000000000006",
		"0000000000000002",
		"0002", str("a1"), "0002", str("o1"), "0001", str("5"), "01",
		"0002", str("b2"), "0000", "0001", str("0"), "00",
	}, ""))
	if err != nil {
		t.Fatal(err)
	}
	b := testBalances()
	got, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encode =\n%x\nwant\n%x", got, want)
	}
	decoded, err := DecodeBalances(want)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, b) {
		t.Fatalf("DecodeBalances =\n%+v\nwant\n%+v", decoded, b)
	}
}

func TestEncodeBalancesRejects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		alter func(b *Balances)
	}{
		{"accounts out of order", func(b *Balances) { b.Accounts[0], b.Accounts[1] = b.Accounts[1], b.Accounts[0] }},
		{"repeated account", func(b *Balances) { b.Accounts[1].Address = b.Accounts[0].Address }},
		{"authorities out of order", func(b *Balances) {
			b.Authorities = append(b.Authorities, Authority{Role: "freeze", Address: "d4"})
		}},
		{"owners out of order", func(b *Balances) { b.Owners[0], b.Owners[1] = b.Owners[1], b.Owners[0] }},
		{"repeated owner", func(b *Balances) { b.Owners[1] = b.Owners[0] }},
	}
	for _, tc := range cases {
		b := testBalances()
		tc.alter(&b)
		if _, err := b.Encode(); !errors.Is(err, ErrUnsorted) {
			t.Errorf("%s: Encode = %v, want %v", tc.name, err, ErrUnsorted)
		}
	}
}

func TestDecodeBalancesRejects(t *testing.T) {
	t.Parallel()
	encoded, err := testBalances().Encode()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{"another domain", replaceOnce(t, encoded, "SHINZO/BALANCE/v1", "SHINZO/BALANCE/v2"), ErrDomain},
		{"accounts out of order", replaceOnce(t, encoded, "b2", "a0"), ErrUnsorted},
		{"repeated account", replaceOnce(t, encoded, "b2", "a1"), ErrUnsorted},
		{"repeated owner", replaceOnce(t, encoded, "o2", "o1"), ErrUnsorted},
		// a1's balance "5" is followed by its frozen flag.
		{"flag that is not 0 or 1", replaceOnce(t, encoded, "5\x01", "5\x02"), ErrFlag},
		{"trailing byte", append(bytes.Clone(encoded), 0), ErrTrailing},
	}
	for _, tc := range cases {
		if _, err := DecodeBalances(tc.input); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: DecodeBalances = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
	for i := range encoded {
		if _, err := DecodeBalances(encoded[:i]); !errors.Is(err, ErrTruncated) {
			t.Errorf("first %d bytes: DecodeBalances = %v, want %v", i, err, ErrTruncated)
		}
	}
}

// A statement that names owners must have a LookupNumber no later than the read's block, and one without owners must
// have none.
func TestBalancesLookup(t *testing.T) {
	t.Parallel()
	for name, alter := range map[string]func(b *Balances){
		"owners without a lookup": func(b *Balances) { b.LookupNumber = 0 },
		"a lookup after the read": func(b *Balances) { b.LookupNumber = 8 },
		"a lookup without owners": func(b *Balances) { b.Owners = nil },
	} {
		b := testBalances()
		alter(&b)
		if _, err := b.Encode(); !errors.Is(err, ErrLookup) {
			t.Errorf("%s: Encode = %v, want %v", name, err, ErrLookup)
		}
	}
	atRead := testBalances()
	atRead.LookupNumber = atRead.Number
	if _, err := atRead.Encode(); err != nil {
		t.Errorf("a lookup at the read's block: Encode = %v", err)
	}
}

// A signature over one kind of statement can never be presented as the other kind.
func TestStatementKindsDoNotMix(t *testing.T) {
	t.Parallel()
	block, err := testStatement().Encode()
	if err != nil {
		t.Fatal(err)
	}
	balances, err := testBalances().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeBalances(block); !errors.Is(err, ErrDomain) {
		t.Errorf("DecodeBalances of a block statement = %v, want %v", err, ErrDomain)
	}
	if _, err := Decode(balances); !errors.Is(err, ErrDomain) {
		t.Errorf("Decode of a balance statement = %v, want %v", err, ErrDomain)
	}
}
