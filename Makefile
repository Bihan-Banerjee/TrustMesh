# Developer task runner. On Windows, run the underlying commands from the
# README quick-start, or use these targets under Git Bash / WSL.

.PHONY: install lint format typecheck test check scenarios core-test tf-validate

install:
	python -m pip install -e ".[dev,graph]"

lint:
	ruff check .

format:
	ruff format .

typecheck:
	mypy

test:
	pytest --cov --cov-report=term-missing

check: lint typecheck test

scenarios:
	trustmesh scenarios emit

core-test:
	cd packages/core && cargo test

tf-validate:
	cd infra/terraform && terraform init -backend=false && terraform validate
