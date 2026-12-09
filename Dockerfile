# Dockerfile — runs the Aegis API + dashboard (uvicorn api.main:app).
#
# Build and run (from the repo root):
#     docker build -t aegis-ndr .
#     docker run --rm -p 8000:8000 aegis-ndr
# then open http://127.0.0.1:8000/
#
# No trained model is baked into the image: models/ is not in the repo,
# and a model trained on whatever happened to be on the build machine
# would be hidden inside the image. Without a model the service runs on
# the hand-written rules alone and /health says so. To add one, train it
# and mount the folder (see "How to run" in the README):
#     docker run --rm -p 8000:8000 -v "$PWD/models:/app/models:ro" aegis-ndr

FROM python:3.11-slim

# Don't write .pyc files into the image, and print logs straight away
# instead of buffering them (so `docker logs` shows them live).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Copy requirements.txt on its own first: Docker caches each step, so
# editing code later does not re-download every package, only changing
# requirements.txt does.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Then the code. .dockerignore keeps out .git, tests, data and models.
COPY . .

# Run as a normal user, not root: the service parses untrusted uploaded
# files, so if scapy ever had a parsing bug, the damage stays inside an
# unprivileged account.
RUN useradd --create-home aegis
USER aegis

EXPOSE 8000

# Docker marks the container unhealthy if /health stops answering.
# python is used instead of curl because the slim image has no curl.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

# 0.0.0.0, not 127.0.0.1: inside a container, 127.0.0.1 is only reachable
# from inside the container itself, so `-p 8000:8000` would not work.
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
