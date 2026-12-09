.PHONY: test test-plugin test-policy fmt install

test: test-plugin test-policy

test-plugin:
	pytest -q

test-policy:
	opa test policy/ -v

fmt:
	terraform fmt -recursive terraform/
	opa fmt -w policy/

install:
	./scripts/install.sh
