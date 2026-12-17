# Reproduces the model-level evaluation on Linux. The live verification
# against the real Windows parsers needs Windows and is not part of this image.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY results ./results

CMD ["sh", "-c", "sigrob fetch && sigrob evaluate --out out --expect results"]
