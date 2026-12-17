# OpenZeppelin Accounts

**Standardized modular tooling and SDK for EVM smart accounts.**

OpenZeppelin Accounts delivers production-ready [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579) modules and a TypeScript SDK for interacting with smart accounts. Because the modules conform to the ERC-7579 standard they can be installed on any compatible account: including [OpenZeppelin's `AccountERC7579`](https://docs.openzeppelin.com/contracts/5.x/api/account#AccountERC7579), [Kernel](https://github.com/zerodevapp/kernel), and the bundled `OpenAccount`.

## Packages

| Package                                                      | Description                                                                                     |
| :----------------------------------------------------------- | :---------------------------------------------------------------------------------------------- |
| [`@openzeppelin/accounts-contracts`](./packages/contracts) | Solidity contracts: `OpenAccount`, validator modules, executor modules, and multisig primitives |
| [`@openzeppelin/accounts-sdk`](./packages/sdk)             | TypeScript SDK: Viem-native account factories and ERC-7579 bundler client actions               |

## Installation

**Contracts (Hardhat / Foundry)**

```bash
npm install @openzeppelin/accounts-contracts
```

**SDK**

```bash
npm install @openzeppelin/accounts-sdk viem
```

## Overview

### Contracts

The contracts package provides:

- **`OpenAccount`**: A production-ready, ERC-4337 and ERC-7579 compliant smart account with EIP-712 signature support and NFT holder capabilities. Deployed via `OpenAccountFactory` at a deterministic address (see [Deployments](#deployments) for each release):
  ```
  0x0A16e500F8b2A11883250e35957f89DF334EFe47
  ```
- **Validators**: Signature validation modules (ECDSA, WebAuthn/passkey).
- **Executors**: Execution modules for spending limits, social recovery, and more.
- **Multisig**: ERC-7913-based multisig and weighted multisig modules, including confidential variants.

### SDK

The SDK wraps [Viem's account abstraction primitives](https://viem.sh/account-abstraction/accounts/smart/toSmartAccount) with ERC-7579-aware helpers:

- **`toOpenAccount`**: Creates a `SmartAccount` instance for the `OpenAccount` contract, supporting both factory-based (counterfactual) and existing-address modes.
- **`toERC7579Account`**: Creates a `SmartAccount` for any ERC-7579 account, accepting caller-supplied address and factory args.
- **`erc7579Actions`**: Viem bundler client extension providing typed methods: `installModules`, `uninstallModules`, `isModuleInstalled`, `supportsModule`, `supportsExecutionMode`, `execute`, and `accountId`.

## Quick Start

```typescript
import { createPublicClient, http, getContract, encodePacked } from 'viem';
import { mainnet } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import { createBundlerClient } from 'viem/account-abstraction';
import { toOpenAccount, erc7579Actions } from '@openzeppelin/accounts-sdk';
import OpenAccountFactoryABI from '@openzeppelin/accounts-contracts/build/contracts/OpenAccountFactory.json' assert { type: 'json' };

const client = createPublicClient({ chain: mainnet, transport: http() });
const signer = privateKeyToAccount('0x<privateKey>');

const factory = getContract({
  address: '0x0A16e500F8b2A11883250e35957f89DF334EFe47',
  abi: OpenAccountFactoryABI.abi,
  client,
});

// Create a smart account backed by an ECDSA validator
const account = await toOpenAccount({
  client,
  signer,
  factory,
  moduleTypeIds: ['validator'],
  modules: ['0x<ecdsaValidatorAddress>'],
  initDatas: [encodePacked(['address'], [signer.address])],
  getStubSignature: async () => '0x' + 'ff'.repeat(65),
});

// Extend a bundler client with ERC-7579 actions
const bundlerClient = createBundlerClient({
  account,
  client,
  transport: http('https://bundler.example.com'),
}).extend(erc7579Actions());

// The first user operation deploys the account automatically
const hash = await bundlerClient.execute({
  calls: [{ to: '0x<recipient>', data: '0x', value: 0n }],
});
```

## Deployments

Singletons are deployed with `CREATE2` through the [deterministic deployment proxy](https://github.com/Arachnid/deterministic-deployment-proxy) (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) and a zero salt, so each one has the same address on every chain. Any change to a contract's bytecode changes its address, so every release lists its own set of addresses. Deployments of a release stay valid after newer releases.

`OpenAccountImplementation` is created by `OpenAccountFactory`'s constructor.

### v0.0.1

Built against OpenZeppelin Contracts `v5.7.0`.

| Contract | Address |
| -------- | ------- |
| `OpenAccountFactory` | `0x0A16e500F8b2A11883250e35957f89DF334EFe47` |
| `OpenAccountImplementation` | `0xd7D842Cdd830300888727c3c1E3e86a6eebC1D75` |
| `ERC7579ECDSAValidator` | `0xAd05109AB2730DB2da308398cB10B6956eE6bd0d` |
| `ERC7579P256Validator` | `0xBA6a21DF8504E7BA40eCeE837C6945563Fa9d17F` |
| `ERC7579WebAuthnValidator` | `0x87f7e197AE61E1e0d1999C984C8D7A9F32Ec25FD` |
| `ERC7579MultisigValidator` | `0x50155A2c1Be687adc4B577A37a7091Ba860E2c55` |
| `ERC7579MultisigWeightedValidator` | `0xB249c3371818BB197deAe6C09D75f13b53674A72` |
| `ERC7579ERC20Spender` | `0xa0Dc0782cd3136C9125AE1106A3B7E002654Cc54` |
| `ERC7579NativeSpender` | `0xbDe75A8FE50BEF8Cb1130121B8c9bd75b807a78f` |
| `ERC7579SocialRecoveryExecutor` | `0x81bD22992A928607b874dd8F251D1Fbc57527383` |

Deployed on: _pending_.

## Documentation

Full documentation is available at **[docs.openzeppelin.com/accounts](https://docs.openzeppelin.com/accounts)**. Its sources live in [`docs`](./docs) and are synced to the [OpenZeppelin docs site](https://github.com/OpenZeppelin/docs) on release.

- [Contracts overview](https://docs.openzeppelin.com/accounts/contracts): account setup, module installation, factory usage
- [SDK overview](https://docs.openzeppelin.com/accounts/sdk): account factories, signers, and bundler client setup
- [ERC-7579 Actions](https://docs.openzeppelin.com/accounts/sdk/actions): full action reference
- [OpenAccount parameters](https://docs.openzeppelin.com/accounts/sdk/open-account): detailed `toOpenAccount` parameter reference
- [API reference](https://docs.openzeppelin.com/accounts/api): generated from the contracts' NatSpec

## Security

This project is maintained by [OpenZeppelin](https://openzeppelin.com). Smart contracts are a nascent technology and carry a high level of technical risk and uncertainty. Using this library is not a substitute for a security audit.

Audit reports are available in [`packages/contracts/audits`](./packages/contracts/audits), which also lists the contracts that have not been audited yet.

This project has not yet had a stable release. Please report security vulnerabilities by email to [security@openzeppelin.com](mailto:security@openzeppelin.com).

## Contributing

Contributions are welcome. Please open an issue or pull request on [GitHub](https://github.com/OpenZeppelin/openzeppelin-accounts).

## License

Released under the [MIT License](./LICENSE).
