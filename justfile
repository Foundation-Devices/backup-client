default: lint test

lint:
    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings

test:
    cargo test --all-features
