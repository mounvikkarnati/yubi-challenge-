FROM python:3.11.11-slim-bookworm
WORKDIR /app
COPY src ./src
COPY policies ./policies
COPY data ./data
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "-m", "voiceguard", "--input", "data/sample_calls.jsonl", "--db", "/tmp/voiceguard.sqlite3"]
