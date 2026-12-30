.PHONY: install test lint check fixtures

install:
	python3 -m pip install -e '.[dev]'

test:
	python3 -c "from thread_loom.outpace.pin import ensure_outpace; ensure_outpace()"
	python3 -m pytest --junitxml=pytest.xml

lint:
	python3 -m ruff check src tests
	python3 -m ruff format --check src tests

check: lint test
	python3 .github/scripts/check-contract-copies.py

fixtures:
	python3 -m thread_loom bypass \
	  --gateway fixtures/bypass/gateway-audit.jsonl \
	  --otel fixtures/bypass/otel-spans.jsonl \
	  --hostnet fixtures/bypass/host-network.jsonl \
	  --saas fixtures/bypass/saas-registry.json \
	  --gateway-key fixtures/bypass/gateway-public.pem
