# TypeScript release crosswalk

These tags record releases of `@request-seal/core` made before the SDK moved
to this repository. The source SHA is the commit each old tag resolves to.
Versions 0.1.0 through 0.5.1 keep their original tags and provenance exclusively
in the archived [baselabs/request-seal-typescript][source] repository. Releases
from baselabs/request_seal use the tag
`baselabs_request_seal_core-v<version>`. The checksums are from the
[npm registry metadata][npm].

| Source repository | Tag | Source commit | npm `dist.integrity` | npm `dist.shasum` |
| --- | --- | --- | --- | --- |
| [Source repository][source] | `v0.1.0` | `d17532754fa0d3ef22effece6ce9f43a894c7abf` | `sha512-GWXC394w2/nFhNw23h9BzUEEdT5R0aIqhq70qkSRDWROvK8rgp5vDgOM1244OUbiP177oiVQr8FEdpOmY3/qBQ==` | `35a602a1457e22f46633cb4f52c09b5527ecf1ef` |
| [Source repository][source] | `v0.2.0` | `23d8d3ec9f267210d46a00318a678fdc34f99d42` | `sha512-EdLtW0F4Dp3zKkTCzrP50mpBM3kbfwB47qS2xHy3q5jsUhZLnHWKevWxhRJS6hVRO7ZOs/EBTxK5VoDexdBjBQ==` | `d9889659e7b69972fb7c6a3a64ad632a9bc16d98` |
| [Source repository][source] | `v0.3.0` | `8d590905b88c2cfed480dbf0ba891fea93222161` | `sha512-z3kuy5KQXAHMJJVE98PAXHITiq21VvcPU/kdxyDKjOEAjxAf8bAqUbPYnJdOYbve2J2Ceb1K5MkQ18ye4+HqzQ==` | `6c51dfdefecf364caac7604885db9e9a92b9e8fd` |
| [Source repository][source] | `v0.4.0` | `97922a269e38f986899effdf7d9d0a923f8b1a93` | `sha512-XRjgzMoRpIfEyD/HKwMauD+QD4TWw8DKxc2TONdwGur0L/CcLhphm7ugGbdPi4rSDn+e5vYHXQH4oytinaMh9g==` | `3b8572ba8d95cf9fe4705d6199c71b9d4195f976` |
| [Source repository][source] | `v0.5.0` | `a97933fec6f01e0d2159a9bd8b09bdc6684bc8a6` | `sha512-5NFAFk+SY9TRD9f4SXgACK3bwSK/g4TPJzuJCZLlytntK9X3pvqxE8fWODPYTqT6os88q56Tsf7lpTc9YhTklQ==` | `547fdac143930944d9a34b979231ed8d86c82e6a` |
| [Source repository][source] | `v0.5.1` | `8ed4194367ff2970824a595b10830d3791e7cdf3` | `sha512-VQrzHe5qWwWRhcNYDc+S7LaG7T/IGQxqbTUgxR66reLrCwfSdBtsjx1miVvD2YAqa4HprHreNPAcjNB6D4wWeg==` | `defbfde488a373174157c7a402ebb42f0a5b3824` |

[source]: https://github.com/baselabs/request-seal-typescript/releases
[npm]: https://registry.npmjs.org/@request-seal/core

## Elixir interoperability

The [reciprocity reference](docs/reference/reciprocity.md) maps the released
Elixir peers to their exchanges. TypeScript and Elixir 2.0.0 share PostgreSQL
replay tables with a cutoff row. Use the [cutoff migration](docs/guides/replay-protection.md#migrate-an-existing-postgresql-table)
for a table created on an earlier replay contract.
