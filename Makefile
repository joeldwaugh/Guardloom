.PHONY: install test lint check fixtures

install:
	python3 -m pip install -e '.[dev]'

test:
	python3 -m pytest

lint:
	python3 -m ruff check src tests
	python3 -m ruff format --check src tests

check: lint test

fixtures:
	python3 -m guardloom bypass \
	  --gateway fixtures/bypass/gateway-audit.jsonl \
	  --otel fixtures/bypass/otel-spans.jsonl \
	  --hostnet fixtures/bypass/host-network.jsonl \
	  --saas fixtures/bypass/saas-registry.json
