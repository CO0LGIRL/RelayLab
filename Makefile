PYTHON ?= python3
.PHONY: build test
build:
	$(PYTHON) -m zipapp src -o relaylab.pyz -p "/usr/bin/env python3"
test:
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -v
