# Blockies Core

The A1 implementation: deterministic Blockies document model, validation, canonical encoding,
transaction engine and document operations. This workspace is deliberately free of I/O, ambient
time, randomness and threads so the same code can compile to WebAssembly (A1).

## Crates

| Crate | Responsibility |
|---|---|
| `crates/bts` | BTS value type expressions (T-1..T-7), parsed and validated with serde |
| `crates/benc` | BENC canonical data forms, strict JSON, JCS bytes and definition digests (N-1..N-9) |
| `crates/conformance` | Runs the A0 JSON fixtures from `blockieslabs/docs` against the A1 crates |

Planned crates (from `docs/architecture/layers.md` and the implementation plan): `doc`, `validate`,
`ops`, `engine`, `wasm`. `crates/conformance` grows with one runner per fixture level.

## Conformance

The normative test data lives in the docs repository, not here:

- `docs/schema/fixtures/benc-vectors.json` — BENC normalisation, rejection, type and digest vectors
- `docs/schema/fixtures/schema-mutations.json` — SCH-* JSON Schema mutations (for the future validator)
- `docs/schema/fixtures/validator-mutations.json` — VAL-* document/command vectors

Run everything currently implemented:

```sh
cargo test --workspace
cargo run -p blockies-conformance -- ../docs/schema/fixtures/benc-vectors.json
```

CI checks out `blockieslabs/docs` and runs the same commands.

## Determinism rules

- Core crates must not depend on wall-clock time, randomness, filesystem, network, or ambient
  environment. `crates/conformance` is the only binary that touches files.
- Parsing JSON at boundaries uses `parse_json_strict` for duplicate-key, lone-surrogate and
  non-finite rejection. Floats use ECMAScript/RFC 8785 formatting via shortest round-trip digits
  (`ryu` + `float_roundtrip` parsing).
- Every state change or canonical byte difference is a conformance bug until a spec decision says
  otherwise.
