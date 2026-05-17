# NodeProof

NodeProof is a Rust-based node readiness checker scaffolded from `docs/nodeproof_technical_spec.md`.

## MVP Scaffold Status

Implemented Milestone 1 foundations:

- Rust workspace with `cli`, `core`, `nvidia`, and `report` crates.
- CLI skeleton aligned with the spec command groups.
- YAML config loader (`nodeproof.yaml`) with defaults.
- Local data/report directory bootstrap.
- JSON output mode for `scan node`.
- Structured logging (`--log-level`, `--log-format`).

## Quick Start

```bash
cargo run -p nodeproof -- --version
cargo run -p nodeproof -- scan node --json
```

## Config

- Default config file path: `./nodeproof.yaml`
- If missing, built-in defaults are used.

See:

- `nodeproof.yaml`
- `examples/policies/policy-nvidia-inference.yaml`
