.PHONY: test lint-sample fmt tf-init tf-test check

test:
	python3 -m unittest discover -s tests -t . -v

lint-sample:
	python3 -m lqa.cli samples/queries.json --ingest samples/ingest.json --budget-gb 250 || test $$? -eq 2

fmt:
	cd terraform && terraform fmt -check -recursive .

tf-init:
	cd terraform && terraform init -backend=false -input=false

tf-test: tf-init
	cd terraform && terraform test

check: test lint-sample tf-test
