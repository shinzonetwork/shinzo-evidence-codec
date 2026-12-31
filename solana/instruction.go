package solana

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Errors returned by DecodeInstruction.
var (
	ErrUnknownInstruction   = errors.New("token program has no instruction with this tag")
	ErrMalformedInstruction = errors.New("instruction's accounts or data do not fit its layout")
)

// Kind is what a token-program instruction does.
type Kind int

// The kinds DecodeInstruction returns. Other covers every other instruction: initializing a mint, a multisig or an
// account's immutable owner, approving or revoking a delegate, closing an account, returning a size or converting an
// amount, and the instructions that act on wrapped SOL alone or move only lamports. None of these changes a balance of any mint but wrapped SOL.
const (
	Other Kind = iota
	Transfer
	MintTo
	Burn
	Freeze
	Thaw
	SetAuthority
	InitializeAccount
)

// AuthorityType is the authority a SetAuthority changes, numbered as the token program numbers them.
type AuthorityType uint8

// The token program's authority types.
const (
	AuthorityMintTokens AuthorityType = iota
	AuthorityFreezeAccount
	AuthorityAccountOwner
	AuthorityCloseAccount
)

// Operation is what a token-program instruction, or one part of a batch, does. Which fields are set depends on Kind.
type Operation struct {
	Kind Kind
	// Source is the account a Transfer or Burn takes tokens from, and Destination the account a Transfer or MintTo
	// adds them to.
	Source, Destination [32]byte
	// Mint is the mint a MintTo, Burn, Freeze, Thaw or InitializeAccount names, or a Transfer made with TransferChecked.
	// A plain Transfer names no mint, and its Mint is zero.
	Mint [32]byte
	// Amount is what a Transfer, MintTo or Burn moves, in base units.
	Amount uint64
	// Account is the account a Freeze or Thaw applies to, the account an InitializeAccount opens, or the mint or account
	// whose authority a SetAuthority changes.
	Account [32]byte
	// AuthorityType is the authority a SetAuthority changes. Authority is the key that approves the change, and
	// NewAuthority is the new holder, nil when the authority is removed. Only an account's owner can give the account a
	// new owner, so for AuthorityAccountOwner, Authority is the previous owner.
	AuthorityType AuthorityType
	Authority     [32]byte
	NewAuthority  *[32]byte
}

// Instruction tags in
// https://github.com/solana-program/token/blob/a33cf713/interface/src/instruction.rs.
const (
	tagInitializeMint byte = iota
	tagInitializeAccount
	tagInitializeMultisig
	tagTransfer
	tagApprove
	tagRevoke
	tagSetAuthority
	tagMintTo
	tagBurn
	tagCloseAccount
	tagFreezeAccount
	tagThawAccount
	tagTransferChecked
	tagApproveChecked
	tagMintToChecked
	tagBurnChecked
	tagInitializeAccount2
	tagSyncNative
	tagInitializeAccount3
	tagInitializeMultisig2
	tagInitializeMint2
	tagGetAccountDataSize
	tagInitializeImmutableOwner
	tagAmountToUIAmount
	tagUIAmountToAmount
	tagWithdrawExcessLamports byte = 38
	tagUnwrapLamports         byte = 45
	tagBatch                  byte = 255
)

// Sizes in instruction data, after the tag.
const (
	amountSize = 8 // the u64 a transfer, mint or burn starts with, little-endian
	// SetAuthority's data is the authority type and a byte that is 1 when the new holder's key follows.
	setAuthoritySize        = 2
	setAuthorityWithKeySize = setAuthoritySize + 32
	// batchPartHeader is the size of a batch part's header: its account count and its data length.
	batchPartHeader = 2
)

// role is the part an account plays in an operation.
type role int

const (
	roleSource role = iota
	roleDestination
	roleMint
	roleAccount
	roleAuthority
)

// DecodeInstruction returns what a token-program instruction does: one operation, or one per part of a batch. Account
// positions and data layouts are those of
// https://github.com/solana-program/token/blob/a33cf713/interface/src/instruction.rs, and a batch is split as
// https://github.com/solana-program/token/blob/a33cf713/pinocchio/program/src/processor/batch.rs splits it. As in the
// program, data past what an instruction reads is ignored. It reads only the fields an Operation carries, so it
// accepts some instructions the program refuses, such as a TransferChecked without its decimals byte: it is meant for
// the instructions of transactions that succeeded.
func DecodeInstruction(accounts [][32]byte, data []byte) ([]Operation, error) {
	if len(data) == 0 || data[0] != tagBatch {
		op, err := decodeOperation(accounts, data)
		if err != nil {
			return nil, err
		}
		return []Operation{op}, nil
	}
	// Each part of a batch is its header, then its data, and it takes the next accounts in order. The program runs a
	// batch only at the top level, so it refuses a part that is a batch.
	var ops []Operation
	data = data[1:]
	for {
		if len(data) < batchPartHeader {
			return nil, fmt.Errorf("%w: batch part %d has no header", ErrMalformedInstruction, len(ops))
		}
		count, end := int(data[0]), batchPartHeader+int(data[1])
		if end == batchPartHeader || len(data) < end || len(accounts) < count || data[batchPartHeader] == tagBatch {
			return nil, fmt.Errorf("%w: batch part %d", ErrMalformedInstruction, len(ops))
		}
		op, err := decodeOperation(accounts[:count], data[batchPartHeader:end])
		if err != nil {
			return nil, fmt.Errorf("batch part %d: %w", len(ops), err)
		}
		ops = append(ops, op)
		if end == len(data) {
			return ops, nil
		}
		accounts, data = accounts[count:], data[end:]
	}
}

// decodeOperation decodes an instruction that is not a batch. It reads only the accounts and data its operation needs.
func decodeOperation(accounts [][32]byte, data []byte) (Operation, error) {
	if len(data) == 0 {
		return Operation{}, fmt.Errorf("%w: no tag", ErrMalformedInstruction)
	}
	tag, data := data[0], data[1:]
	var op Operation
	var err error
	switch tag {
	case tagTransfer:
		op, err = operation(Transfer, accounts, roleSource, roleDestination)
	case tagTransferChecked:
		op, err = operation(Transfer, accounts, roleSource, roleMint, roleDestination)
	case tagMintTo, tagMintToChecked:
		op, err = operation(MintTo, accounts, roleMint, roleDestination)
	case tagBurn, tagBurnChecked:
		op, err = operation(Burn, accounts, roleSource, roleMint)
	case tagFreezeAccount:
		return operation(Freeze, accounts, roleAccount, roleMint)
	case tagThawAccount:
		return operation(Thaw, accounts, roleAccount, roleMint)
	case tagSetAuthority:
		return decodeSetAuthority(accounts, data)
	case tagInitializeAccount, tagInitializeAccount2, tagInitializeAccount3:
		return operation(InitializeAccount, accounts, roleAccount, roleMint)
	case tagInitializeMint, tagInitializeMint2, tagInitializeMultisig, tagInitializeMultisig2, tagInitializeImmutableOwner,
		tagApprove, tagApproveChecked, tagRevoke,
		tagGetAccountDataSize, tagAmountToUIAmount, tagUIAmountToAmount,
		// An account must hold no tokens to close, unless its mint is wrapped SOL.
		tagCloseAccount,
		// These apply to wrapped SOL only, or move lamports and no tokens.
		tagSyncNative, tagUnwrapLamports, tagWithdrawExcessLamports:
		return Operation{Kind: Other}, nil
	default:
		return Operation{}, fmt.Errorf("%w: %d", ErrUnknownInstruction, tag)
	}
	// What is left is a transfer, mint or burn, whose data starts with its amount.
	if err != nil {
		return Operation{}, err
	}
	if len(data) < amountSize {
		return Operation{}, fmt.Errorf("%w: %d data bytes, want an amount", ErrMalformedInstruction, len(data))
	}
	op.Amount = binary.LittleEndian.Uint64(data)
	return op, nil
}

// decodeSetAuthority decodes SetAuthority, whose accounts are the mint or account and its current authority.
func decodeSetAuthority(accounts [][32]byte, data []byte) (Operation, error) {
	op, err := operation(SetAuthority, accounts, roleAccount, roleAuthority)
	if err != nil {
		return Operation{}, err
	}
	if len(data) < setAuthoritySize {
		return Operation{}, fmt.Errorf("%w: %d data bytes", ErrMalformedInstruction, len(data))
	}
	op.AuthorityType = AuthorityType(data[0])
	if op.AuthorityType > AuthorityCloseAccount {
		return Operation{}, fmt.Errorf("%w: authority type %d", ErrMalformedInstruction, data[0])
	}
	switch {
	case data[1] == 0: // the authority is removed
	case data[1] == 1 && len(data) >= setAuthorityWithKeySize:
		holder := [32]byte(data[setAuthoritySize:setAuthorityWithKeySize])
		op.NewAuthority = &holder
	default:
		return Operation{}, fmt.Errorf("%w: new authority flag %d with %d data bytes", ErrMalformedInstruction, data[1], len(data))
	}
	return op, nil
}

// operation returns an operation of the given kind whose fields are the instruction's first accounts, in the order
// roles lists them. It fails when the instruction names fewer accounts than roles.
func operation(kind Kind, accounts [][32]byte, roles ...role) (Operation, error) {
	if len(accounts) < len(roles) {
		return Operation{}, fmt.Errorf("%w: %d accounts, want %d", ErrMalformedInstruction, len(accounts), len(roles))
	}
	op := Operation{Kind: kind}
	for i, r := range roles {
		switch r {
		case roleSource:
			op.Source = accounts[i]
		case roleDestination:
			op.Destination = accounts[i]
		case roleMint:
			op.Mint = accounts[i]
		case roleAccount:
			op.Account = accounts[i]
		case roleAuthority:
			op.Authority = accounts[i]
		}
	}
	return op, nil
}
