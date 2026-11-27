PY := .venv/Scripts/python.exe

.PHONY: setup certs test smoke demo-advanced run-attack run-secure clean

setup:
	python -m venv .venv
	$(PY) -m pip install -r requirements-dev.txt

certs:
	bash generate_certs.sh

test:
	$(PY) -m pytest -q

smoke:
	$(PY) scripts/smoke.py

demo-advanced:
	$(PY) scripts/advanced_demo.py

run-attack:
	@echo "Terminal A:  $(PY) phase1_attack/evil_proxy.py"
	@echo "Terminal B:  $(PY) phase1_attack/victim_app.py"
	@echo "Then open http://127.0.0.1:5000"

run-secure:
	@echo "Terminal A:  $(PY) phase2_defense/secure_gateway.py"
	@echo "Terminal B:  $(PY) phase2_defense/secure_app.py"
	@echo "Then open http://127.0.0.1:5001"

clean:
	rm -rf .venv __pycache__ */__pycache__ .pytest_cache
