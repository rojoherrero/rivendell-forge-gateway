BADGE_SCRIPT := ../rivendell-forge-docs/scripts/update-coverage-badge.sh
MUTATION_BADGE_SCRIPT := ../rivendell-forge-docs/scripts/update-mutation-badge.sh
MUTATION_MIN_SCORE ?= 85
DIFF_BASE ?= HEAD
COVERAGE_IGNORE := (tests/|tests\.rs$$|test_fakes\.rs$$|src/main\.rs$$)
LOCAL_SECRETS_DIR ?= ../rivendell-forge-docs/infra/.local-secrets
LOCAL_SESSION_KEY_FILE ?= $(LOCAL_SECRETS_DIR)/session_key

.PHONY: fmt lint test coverage mutants mutants-diff build-image run-local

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

mutants:
	rm -rf mutants && mkdir -p mutants
	@rc=0; cargo mutants --output mutants || rc=$$?; \
	if [ "$$rc" -ne 0 ] && [ "$$rc" -ne 2 ]; then exit "$$rc"; fi
	$(MUTATION_BADGE_SCRIPT) README.md --from-cargo-mutants mutants/mutants.out/outcomes.json --min-score $(MUTATION_MIN_SCORE)
	@echo "Missed mutants: mutants/mutants.out/missed.txt"
	@echo "Outcomes JSON:  mutants/mutants.out/outcomes.json"

mutants-diff:
	@TMP=$$(mktemp); \
	trap 'rm -f "$$TMP"' EXIT; \
	git diff $(DIFF_BASE) > "$$TMP"; \
	if [ ! -s "$$TMP" ]; then \
		echo "No diff relative to $(DIFF_BASE); skipping mutants-diff."; \
		exit 0; \
	fi; \
	rm -rf mutants && mkdir -p mutants; \
	rc=0; cargo mutants --output mutants --in-diff "$$TMP" || rc=$$?; \
	if [ "$$rc" -ne 0 ] && [ "$$rc" -ne 2 ]; then exit "$$rc"; fi; \
	echo "Missed mutants: mutants/mutants.out/missed.txt"; \
	echo "Outcomes JSON:  mutants/mutants.out/outcomes.json"

build-image:
	podman build --network=host -t rivendell-forge-gateway:local -f Containerfile .

run-local:
	@if [ ! -s "$(LOCAL_SESSION_KEY_FILE)" ]; then \
		echo "Missing or empty $(LOCAL_SESSION_KEY_FILE). Run ../rivendell-forge-docs/infra/up.sh --deps-only first." >&2; \
		exit 1; \
	fi
	SESSION_KEY_FILE="$(LOCAL_SESSION_KEY_FILE)" cargo run
