package statement

import "fmt"

// Balances is what a generator attests about one read of a token at one block: its supply, the accounts with authority
// over it, and the balances of the accounts the read asked for. Amounts are decimal, in base units. It is encoded like
// Statement, and a flag as one byte, 0 or 1.
//
// On Solana a read can also name owners. The generator looks up each owner's token accounts of the token, and Accounts
// then also holds every account it found that the same owner still held at the read's block. Owners is empty on other
// chains.
type Balances struct {
	Chain       string // CAIP-2 chain ID
	Token       string
	Number      uint64
	Hash        string
	ParentHash  string
	Supply      string
	Authorities []Authority
	Owners      []string
	Accounts    []Account
}

// Authority is an account with authority over the token, named by its role.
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
