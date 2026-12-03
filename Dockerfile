FROM python:3.11.11-slim-bookworm
WORKDIR /app
COPY src ./src
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "-m", "voiceguard.demo"]
