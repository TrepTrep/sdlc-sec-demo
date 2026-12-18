PYTHON ?= python
.PHONY: init verify sast sca dast test
init:
	$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt
verify: sast sca dast test
sast:
	mkdir -p reports
	$(PYTHON) -m bandit -r src --ignore-nosec --severity-level all -f json -o reports/bandit.json
	$(PYTHON) -c 'import json; d=json.load(open("reports/bandit.json")); assert not d["errors"] and d["metrics"]["_totals"]["loc"]>0'
sca:
	mkdir -p reports
	$(PYTHON) -m pip_audit -r requirements.txt --no-deps --disable-pip -f json -o reports/sca.json
	$(PYTHON) -c 'import json; d=json.load(open("reports/sca.json"))["dependencies"]; assert d and all("skip_reason" not in x for x in d)'
dast:
	$(PYTHON) tools/check.py reports
test:
	mkdir -p reports
	$(PYTHON) -m unittest discover -s tests -v > reports/tests.txt 2>&1 || { cat reports/tests.txt; exit 1; }
	cat reports/tests.txt
