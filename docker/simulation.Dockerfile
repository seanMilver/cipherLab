# Image for the client-server experiment under network conditions (step 5).
#
# The base image is pinned by digest, not only by tag, so the same Python and the
# same OpenSSL are used every time (review NFR-03): python:3.12-slim-trixie =
# Debian 13, Python 3.12.16, OpenSSL 3.5.10 (has ML-KEM). iproute2 provides `tc`
# for netem; its version is recorded in every report.
FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY examples ./examples
COPY tests/fixtures ./tests/fixtures
# Editable install keeps examples/ and tests/fixtures/ where the code expects them.
RUN pip install --no-cache-dir -e .
