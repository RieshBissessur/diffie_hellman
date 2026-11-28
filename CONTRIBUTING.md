# Contributing

Thanks for taking the time to contribute.

## Before you start

- Open an issue to discuss non-trivial changes before writing code.
- Report security problems privately through a GitHub security advisory rather
  than in a public issue.

## Requirements

- Rust 1.89 or later (see `rust-version` in `Cargo.toml`).
- `git`, `make`, and a POSIX shell for the developer scripts.

## Setup

```sh
git clone https://github.com/RieshBissessur/diffie_hellman.git
cd diffie_hellman
make hooks   # install the pre-commit hook
```

`make hooks` points `core.hooksPath` at `.githooks`, so the hook runs on every
commit. It formats, lints, and tests the crate.

## Checks

Run the same checks CI runs:

```sh
make check   # cargo fmt --all --check + clippy -D warnings
make test    # unit, integration, and doc tests
```

Or invoke cargo directly:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Code guidelines

- `unsafe` is forbidden (`unsafe_code = "forbid"`).
- Library code must not panic: return an `Error` instead of using `unwrap`,
  `expect`, `panic!`, indexing, or slicing. Tests are exempt.
- Every public item needs documentation; `missing_docs` is denied.
- Keep secrets out of `Debug` output and zeroize key material on drop.
- Add tests for new behaviour, including error paths.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add a feature
fix: correct a bug
docs: update documentation
test: add or change tests
refactor: change code without changing behaviour
chore: tooling or dependency updates
```

Mark breaking changes with `!` (for example `feat!:`) and explain them in the
commit body.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make the change, add tests, and update `CHANGELOG.md` under `Unreleased`.
3. Run `make check` and `make test`.
4. Open a pull request describing the change and its motivation.
