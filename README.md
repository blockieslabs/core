# Blockies Core

The A1 implementation: deterministic Blockies document model, validation, canonical encoding,
transaction engine and document operations. This workspace is deliberately free of I/O, ambient
time, randomness and threads so the same code can compile to WebAssembly (A1).

## Crates

| Crate | Responsibility |
|---|---|
| `crates/bts` | BTS value type expressions (T-1..T-7), parsed and validated with serde |
| `crates/schema` | Schema-shape pass: embedded JSON Schema 2020-12 subset validator for `blockies-0.schema.json` |
| `crates/benc` | BENC canonical data forms, strict JSON, JCS bytes and definition digests (N-1..N-9) |
| `crates/validate` | Cross-reference, invariant, value-type and authority validation (BCM/BPS/BCS/BTS/BVS/BPR) |
| `crates/ops` | Template operations `save_as`, `instantiate`, `fork` (BCS) |
| `crates/engine` | Deterministic transaction phases, generations, dispatch, effects and trace (BPS/BVS/BFX) |
| `crates/wasm` | Handle-based WASM boundary (`WorldHandle`) plus pure JSON helpers |
| `crates/conformance` | Runs the A0 JSON fixtures from `blockieslabs/docs` against the A1 crates |

`WorldHandle` keeps the World and its engine runtime in memory and exchanges JSON strings at
the boundary. Hosts can register step/compute/reducer callbacks (`register_step`,
`register_compute`, `register_reducer`) backed by A2 adapters, grant effects, submit internal
completion events, drain `next_transaction()`, and take committed outbox entries. `crates/wasm`
also builds natively for conformance tests and compiles for `wasm32-unknown-unknown`.

Build Node bindings locally:

```sh
cargo build -p blockies-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target nodejs --out-dir pkg target/wasm32-unknown-unknown/release/blockies_wasm.wasm
printf '{"type":"commonjs"}\n' > pkg/package.json
```

## Conformance

The normative test data lives in the docs repository, not here:

- `docs/schema/fixtures/benc-vectors.json` — BENC normalisation, rejection, type and digest vectors
- `docs/schema/fixtures/validator-mutations.json` — VAL-* document and command vectors
- `docs/schema/examples/*.json` — positive Worlds plus `trace-a`, `template-gauge`, `template-origin`
- `docs/schema/fixtures/schema-mutations.json` — SCH-* JSON Schema mutations (covered by the Rust schema pass and the TS oracle)

Run everything currently implemented:

```sh
cargo test --workspace
cargo run -p blockies-conformance -- ../docs/schema/fixtures/benc-vectors.json
```

`cargo test --workspace` runs the BENC runner, schema mutations, validator mutation/authority
vectors, positive examples, the operation vectors, all 12 RT runtime vectors (RT-A/B/C/D/E/V)
through the Rust engine with injected closures, and the WASM handle round-trip tests. CI checks out `blockieslabs/docs` next to the crates and runs
the same commands. Tests locate fixtures via `BLOCKIES_DOCS`, or by searching `docs/`, `../docs`,
`../../docs`, `../../../docs`, `../../../../docs`.

## Determinism rules

- Core crates must not depend on wall-clock time, randomness, filesystem, network, or ambient
  environment. Test code and `crates/conformance` are the only places that read files.
- Parsing JSON at boundaries uses `parse_json_strict` for duplicate-key, lone-surrogate and
  non-finite rejection. Floats use ECMAScript/RFC 8785 formatting via shortest round-trip digits
  (`ryu` + `float_roundtrip` parsing).
- Every state change or canonical byte difference is a conformance bug until a spec decision says
  otherwise.
