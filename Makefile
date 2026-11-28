.PHONY: hooks fmt check test

# Install the repository's git hooks.
hooks:
	git config core.hooksPath .githooks
	@echo "installed pre-commit hook (.githooks/pre-commit)"

fmt:
	cargo fmt --all

check:
	cargo fmt --all --check
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test
