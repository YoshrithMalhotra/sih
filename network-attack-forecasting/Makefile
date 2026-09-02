.PHONY: install test web-install web-build smoke demo submission

install:
	python3 -m venv .venv
	.venv/bin/python -m pip install -e '.[dev,ml,demo]'
	$(MAKE) web-install
	$(MAKE) web-build

test:
	.venv/bin/ruff check .
	.venv/bin/python -m pytest -q
	cd web && npm run lint
	cd web && npm run build

web-install:
	cd web && npm ci

web-build:
	cd web && npm run build

smoke:
	.venv/bin/attack-generate-demo /tmp/sih26153-demo.csv --windows 128
	.venv/bin/attack-train-world /tmp/sih26153-demo.csv --config config/world_model.json --output-dir /tmp/sih26153-artifact
	.venv/bin/attack-forecast-world /tmp/sih26153-demo.csv --artifact-dir /tmp/sih26153-artifact --steps 5

demo:
	.venv/bin/attack-demo

submission:
	.venv/bin/python scripts/build_architecture_pdf.py
	.venv/bin/python scripts/build_presentation.py
