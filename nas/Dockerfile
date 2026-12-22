# webmux hub: Python + aiohttp, and openssl for the local CA.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir "aiohttp>=3.13,<4"
WORKDIR /app
COPY webmux.py webmux_hub.py ./
USER 1026:100
CMD ["python", "-u", "webmux_hub.py"]
