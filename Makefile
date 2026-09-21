.PHONY: install dev run audit test test-live lint demo clean

PY ?= python3

install:            ## install the package
	$(PY) -m pip install .

dev:                ## editable install with test tooling
	$(PY) -m pip install -e ".[dev]"

run:                ## start the web dashboard
	$(PY) app.py

audit:              ## one-shot scored audit (DOMAIN=example.com)
	dnssec-validator audit $(or $(DOMAIN),example.com)

test:               ## offline unit tests
	$(PY) -m pytest

test-live:          ## unit tests + live Internet checks
	DNSSEC_NETWORK_TESTS=1 $(PY) -m pytest

lint:
	ruff check dnssec_validator tests

demo:               ## run every command once against public zones
	dnssec-validator validate example.com A
	dnssec-validator resolve example.com A --brief
	dnssec-validator denial mail.example.com TXT
	dnssec-validator lifecycle example.com
	dnssec-validator tamper demo example.com

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -exec rm -rf {} +
