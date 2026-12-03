FROM python:3.11.11-slim-bookworm
WORKDIR /app
COPY src ./src
COPY policies ./policies
COPY data ./data
COPY tools ./tools
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "tools/run_demo.py"]
