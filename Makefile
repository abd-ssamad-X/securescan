.PHONY: install install-dev test lint scan clean

install:
	pip install -e .

install-dev:
	pip install -e .
	pip install -r requirements-dev.txt

test:
	pytest tests/ -v

lint:
	ruff check securescan tests

scan:
	securescan scan . --json scan-report.json --html scan-report.html

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	rm -f scan-report.json scan-report.html
