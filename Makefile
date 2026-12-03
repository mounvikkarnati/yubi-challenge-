.PHONY: run docker-run local-run

run:
	@if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		$(MAKE) docker-run; \
	else \
		echo "Docker daemon unavailable; running the dependency-free local demo"; \
		$(MAKE) local-run; \
	fi

docker-run:
	docker build -t yubi-challenge . && docker run --rm yubi-challenge

local-run:
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m demo
