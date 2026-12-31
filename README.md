# shinzo-evidence-codec

Go library for the statements Shinzo generators sign and the evidence hosts check them against.

## Packages

| package | contents |
| --- | --- |
| `statement` | Encoding and decoding of what a generator signs: a statement for each block, and a balance statement for each read of a token's balances |
| `sig` | ES256K signature verification over a statement |
| `merkle` | RFC 9162 Merkle tree hash with SHA-256 |
| `evm` | EVM headers and block time, receipt and transaction records with their proofs, account and storage proofs |
| `tron` | Tron headers, transaction records with the proof that they are in the block, and readings of a token's supply and balances |
| `solana` | Solana headers, records of the successful transactions whose token balances list an account of the mint or that run an SPL Token instruction naming the mint or such an account, and decoding of those instructions |
| `rule` | Decides whether enough of a chain's listed signers agree on a block, checking each signed claim against the documents held for it, and reads a block's header, logs and agreed capture |

`rule` picks a chain's family by its CAIP-2 namespace. It implements the `evm` family (Ethereum, BSC and other `eip155` chains), the `tron` family and the `solana` family, and `rule.New` refuses any other namespace.

An EVM header commits to logs and state, so both are proven. A Tron header commits to transactions only: a record's transaction is proven to be in the block and to have succeeded, while its logs and a token's supply and balances rest on the signers. On Solana, a node's getBlock answer carries none of the block's entries, and the token balances and inner instructions a record holds are results of running the transactions, which no block hash commits to, so the header and the records rest on the signers. On the Tron and Solana families `rule.New` requires more than half of the signers. Solana skips slots, so a block's parent can be more than one slot below it.

## Test vectors

`testdata/vectors` holds one Ethereum, one BSC and one Tron block: the node's answers (`*.node.json.gz`) and the codec's outputs for that block (`*.json`). Other implementations can check their outputs against these files.

## Development

```sh
go test ./...
golangci-lint run
```

CI runs golangci-lint v2.15.0.

## License

MIT
