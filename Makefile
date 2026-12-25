BADGE_SCRIPT := ../rivendell-forge-docs/scripts/update-coverage-badge.sh
COVERAGE_IGNORE := (tests/|tests\.rs$$|test_fakes\.rs$$|src/main\.rs$$)

.PHONY: fmt lint test coverage build-image

fmt:
	cargo fmt --check

lint:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

coverage:
	rm -rf coverage && mkdir -p coverage
	cargo llvm-cov clean --workspace
	cargo llvm-cov --no-report --lib
	cargo llvm-cov report --ignore-filename-regex '$(COVERAGE_IGNORE)'
	cargo llvm-cov report --ignore-filename-regex '$(COVERAGE_IGNORE)' --lcov --output-path coverage/lcov.info
	cargo llvm-cov report --ignore-filename-regex '$(COVERAGE_IGNORE)' --html --output-dir coverage/.html-tmp
	cp -R coverage/.html-tmp/html/. coverage/
	rm -rf coverage/.html-tmp
	@test -x $(BADGE_SCRIPT) && $(BADGE_SCRIPT) README.md --from-lcov coverage/lcov.info || true
	@echo "HTML report: coverage/index.html"
	@echo "LCOV report: coverage/lcov.info"

build-image:
	podman build --network=host -t rivendell-forge-gateway:local -f Containerfile .
