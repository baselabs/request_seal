# 0005: The shared corpus is the only oracle, with separate corpus and error-vocabulary pins

Status: Accepted

## Context

Both implementations use independently published corpus bytes and expectations to agree on wire bytes, verification facts, and rejection reasons. Neither implementation generates the other's expected values.

## Decision

`CORPUS_PIN` in `src/constants.ts` pins the `baselabs_request_seal-v2.0.0` corpus release, commit, and index digest. `ELIXIR_ERROR_PIN` in `src/errors/parity.ts` independently pins the error-vocabulary source. Both name commit `77ba2b1f9affd7d58eeb95856279fc0396afc2c3`. The live reciprocal peers run Hex 2.0.1 under a [separate pin](0008-reciprocal-exchange-with-the-published-elixir-package.md).
Vendoring verifies release assets, archive paths, and every digest before updating the corpus and its pin together. The same runner accounts for every case and requires the known-positive case to execute and match. The format reference defines the counts and the case exceptions. Integrity failures, unsupported surfaces or formats, and disagreements fail.
The vocabulary is extracted from pinned public source by `scripts/extract-elixir-reasons.ts`, rendered by `scripts/render-parity.ts`, and re-extracted in CI.

## Consequences

A self-consistent replacement corpus cannot establish that another consumer
adopted the same pin. The [error parity reference](../reference/error-parity.md)
describes vocabulary differences independently of the corpus selection.
