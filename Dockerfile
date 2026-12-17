FROM python:3.12-slim AS app
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=bind,source=.,target=/context if [ -d /context/wheelhouse ]; then pip install --no-cache-dir --no-index --find-links=/context/wheelhouse -r requirements.txt; else pip install --no-cache-dir -r requirements.txt; fi
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
COPY src src
COPY config config
COPY scripts scripts
CMD ["python","scripts/experiment.py"]

FROM app AS lab
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*
CMD ["python","scripts/lab.py","runs/control","restricted"]
