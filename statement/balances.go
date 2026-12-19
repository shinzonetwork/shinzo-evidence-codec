package statement

import "fmt"

const (
	// BalanceDomain is the first field of every balance statement, so that neither kind decodes as the other.
	BalanceDomain = "SHINZO/BALANCE/v1"
	// RoleOwner names a token contract's owner among a balance statement's authorities.
	RoleOwner = "owner"
	// RoleMintAuthority names a Solana mint's mint authority among a balance statement's authorities.
	RoleMintAuthority = "mintAuthority"
	// RoleFreezeAuthority names a Solana mint's freeze authority among a balance statement's authorities.
	RoleFreezeAuthority = "freezeAuthority"
)

// Balances is what a generator signs about one read of a token at one block, on a chain whose blocks do not commit to
// state, such as Tron or Solana: the token's supply, the accounts with authority over it, and the balances of the
// accounts the read asked for, each as it is after the block's transactions. Amounts are decimal, in base units.
// Addresses are written as a block statement's claims write an asset: 40 lower-case hex digits on Tron, without the
// 0x41 prefix, and a 32-byte key in base58 on Solana. Ordering compares these strings. It is encoded like Statement
// under its own domain, and a flag as one byte, 0 or 1.
//
// On Solana a read can also name owners. Owners lists them, so an owner with no token accounts still shows that it was
// asked for. The generator looks up each owner's token accounts of the token at a finalized block no later than
// Number, and Accounts then also holds each account found that one of Owners holds at Number. An account opened
// between the lookup and Number is not listed. Owners is empty on other chains.
type Balances struct {
	Chain       string // CAIP-2 chain ID
	Token       string // the token's address
	Number      uint64 // the block the node read at
	Hash        string // the block's hash, written as the chain's block statements write it
	ParentHash  string // the parent block's hash, written the same way
	Supply      string
	Authorities []Authority
	Owners      []string
	Accounts    []Account
}

// Authority is an account with authority over the token, named by its role: RoleOwner on Tron, RoleMintAuthority or
// RoleFreezeAuthority on Solana. A role the token gives to no account is left out.
type Authority struct {
	Role    string
	Address string
}

// Account is an account's balance of the token, and whether the token has frozen it. On Solana the account is a token
// account, and Owner is its owner as the token program records it; on other chains Owner is empty.
type Account struct {
	Address string
	Owner   string
	Balance string
	Frozen  bool
}

// Encode returns the bytes a generator signs. Authorities must be sorted by role, owners in ascending order and accounts
// by address, each without repeats.
func (b Balances) Encode() ([]byte, error) {
	if err := b.checkOrder(); err != nil {
		return nil, err
	}
	var e encoder
	e.str(BalanceDomain)
	e.str(b.Chain)
	e.str(b.Token)
	e.u64(b.Number)
	e.str(b.Hash)
	e.str(b.ParentHash)
	e.str(b.Supply)
	e.u64(uint64(len(b.Authorities)))
	for _, a := range b.Authorities {
		e.str(a.Role)
		e.str(a.Address)
	}
	e.u64(uint64(len(b.Owners)))
	for _, o := range b.Owners {
		e.str(o)
	}
	e.u64(uint64(len(b.Accounts)))
	for _, a := range b.Accounts {
		e.str(a.Address)
		e.str(a.Owner)
		e.str(a.Balance)
		e.flag(a.Frozen)
	}
	if e.err != nil {
		return nil, e.err
	}
	return e.b, nil
}

// DecodeBalances parses bytes written by Balances.Encode.
func DecodeBalances(raw []byte) (Balances, error) {
	d := decoder{b: raw}
	if domain := d.str(); d.err == nil && domain != BalanceDomain {
		return Balances{}, fmt.Errorf("%w: %q", ErrDomain, domain)
	}
	b := Balances{
		Chain:      d.str(),
		Token:      d.str(),
		Number:     d.u64(),
		Hash:       d.str(),
		ParentHash: d.str(),
		Supply:     d.str(),
	}
	for n := d.u64(); n > 0 && d.err == nil; n-- {
		b.Authorities = append(b.Authorities, Authority{Role: d.str(), Address: d.str()})
	}
	for n := d.u64(); n > 0 && d.err == nil; n-- {
		b.Owners = append(b.Owners, d.str())
	}
	for n := d.u64(); n > 0 && d.err == nil; n-- {
		b.Accounts = append(b.Accounts, Account{Address: d.str(), Owner: d.str(), Balance: d.str(), Frozen: d.flag()})
	}
	if d.err != nil {
		return Balances{}, d.err
	}
	if len(d.b) > 0 {
		return Balances{}, fmt.Errorf("%w: %d", ErrTrailing, len(d.b))
	}
	if err := b.checkOrder(); err != nil {
		return Balances{}, err
	}
	return b, nil
}

func (b Balances) checkOrder() error {
	for i := 1; i < len(b.Authorities); i++ {
		if b.Authorities[i].Role <= b.Authorities[i-1].Role {
			return fmt.Errorf("authority %q: %w", b.Authorities[i].Role, ErrUnsorted)
		}
	}
	for i := 1; i < len(b.Owners); i++ {
		if b.Owners[i] <= b.Owners[i-1] {
			return fmt.Errorf("owner %q: %w", b.Owners[i], ErrUnsorted)
		}
	}
	for i := 1; i < len(b.Accounts); i++ {
		if b.Accounts[i].Address <= b.Accounts[i-1].Address {
			return fmt.Errorf("account %q: %w", b.Accounts[i].Address, ErrUnsorted)
		}
	}
	return nil
}
