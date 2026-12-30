package solana

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Compares the encoding with bytes written out by hand. If two fields of Header swapped places, encoding a header and
// decoding it again would still work, but every header hash would change.
func TestEncodeHeader(t *testing.T) {
	t.Parallel()
	want := fromHex(t,
		"f84b",                         // a list of 75 bytes
		"820102",                       // Slot
		"820101",                       // ParentSlot
		"a0", strings.Repeat("aa", 32), // Hash
		"a0", strings.Repeat("bb", 32), // ParentHash
		"820304", // Time
	)
	got, err := EncodeHeader(Header{
		Slot: 0x0102, ParentSlot: 0x0101,
		Hash: common.HexToHash(strings.Repeat("aa", 32)), ParentHash: common.HexToHash(strings.Repeat("bb", 32)),
		Time: 0x0304,
	})
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("EncodeHeader = %x, %v; want %x", got, err, want)
	}
}

// Compares the encoding of one record with bytes written out by hand, for the same reason as TestEncodeHeader. The root
// of a single record is its RFC 9162 leaf hash: the SHA-256 of a zero byte followed by the record.
func TestEncodeRecords(t *testing.T) {
	t.Parallel()
	record := fromHex(t,
		"f8b5",                           // a list of 181 bytes
		"07",                             // Index
		"b840", strings.Repeat("51", 64), // Signature
		"f846", "f844", // Accounts, of one account
		"a0", strings.Repeat("a1", 32), // Address
		"a0", strings.Repeat("b2", 32), // Owner
		"05", "03", // Before, After
		"e9", "e8", // Instructions, of one instruction
		"01", "02", // Outer, Inner
		"e1", "a0", strings.Repeat("a1", 32), // Accounts
		"83", "030201", // Data
	)
	encoded, root, err := EncodeRecords([]Record{{
		Index: 7, Signature: [64]byte(bytes.Repeat([]byte{0x51}, 64)),
		Accounts: []Account{{
			Address: [32]byte(bytes.Repeat([]byte{0xa1}, 32)), Owner: [32]byte(bytes.Repeat([]byte{0xb2}, 32)), Before: 5, After: 3,
		}},
		Instructions: []Instruction{{
			Outer: 1, Inner: 2, Accounts: [][32]byte{[32]byte(bytes.Repeat([]byte{0xa1}, 32))}, Data: []byte{3, 2, 1},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if want := append(fromHex(t, "f8b7"), record...); !bytes.Equal(encoded, want) {
		t.Errorf("EncodeRecords = %x, want %x", encoded, want)
	}
	if want := sha256.Sum256(append([]byte{0}, record...)); root != want {
		t.Errorf("root = %x, want %x", root, want)
	}
}

func fromHex(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(parts, ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
