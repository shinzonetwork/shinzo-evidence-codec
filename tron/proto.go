package tron

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"google.golang.org/protobuf/encoding/protowire"
)

// Field numbers in java-tron's protocol/src/main/protos/core/Tron.proto @ GreatVoyage-v4.8.2.4, grouped by message:
// Block, BlockHeader, BlockHeader.raw, Transaction and Transaction.Result.
const (
	blockTransactions protowire.Number = 1
	blockHeader       protowire.Number = 2

	headerRaw protowire.Number = 1

	rawTimestamp  protowire.Number = 1
	rawTxTrieRoot protowire.Number = 2
	rawParentHash protowire.Number = 3
	rawNumber     protowire.Number = 7

	transactionRaw    protowire.Number = 1
	transactionResult protowire.Number = 5

	resultContractRet protowire.Number = 3
)

// contractRetSuccess is Transaction.Result.contractResult.SUCCESS.
const contractRetSuccess = 1

// errField is returned when a field a decoder needs is missing or has the wrong length.
var errField = errors.New("missing or malformed field")

// message is a decoded protobuf message: the last value of each varint field and every value of each
// length-delimited one.
type message struct {
	varints map[protowire.Number]uint64
	bytes   map[protowire.Number][][]byte
}

func parseMessage(b []byte) (message, error) {
	m := message{varints: make(map[protowire.Number]uint64), bytes: make(map[protowire.Number][][]byte)}
	for len(b) > 0 {
		number, wireType, n := protowire.ConsumeTag(b)
		if n < 0 {
			return message{}, protowire.ParseError(n)
		}
		b = b[n:]
		if n = protowire.ConsumeFieldValue(number, wireType, b); n < 0 {
			return message{}, protowire.ParseError(n)
		}
		if wireType == protowire.VarintType {
			m.varints[number], _ = protowire.ConsumeVarint(b)
		}
		if wireType == protowire.BytesType {
			v, _ := protowire.ConsumeBytes(b)
			m.bytes[number] = append(m.bytes[number], v)
		}
		b = b[n:]
	}
	return m, nil
}

// one returns the value of a length-delimited field that occurs once.
func (m message) one(number protowire.Number) ([]byte, error) {
	if len(m.bytes[number]) != 1 {
		return nil, fmt.Errorf("field %d: %w", number, errField)
	}
	return m.bytes[number][0], nil
}

func (m message) hash(number protowire.Number) (common.Hash, error) {
	b, err := m.one(number)
	if err != nil {
		return common.Hash{}, err
	}
	if len(b) != common.HashLength {
		return common.Hash{}, fmt.Errorf("field %d has %d bytes: %w", number, len(b), errField)
	}
	return common.Hash(b), nil
}
