# Runtime image for the read-only preflight of the two ACC roles. Not built, not deployed, no secrets baked in.
# Base: python 3.13.18-slim, pinned by image-index digest (read from the public registry); the lock is linux/amd64 only.
FROM --platform=linux/amd64 python:3.13.18-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements-signing.txt ./
RUN pip install --require-hashes --only-binary=:all: -r requirements-signing.txt
COPY gate/ gate/
COPY integration/ integration/
COPY signing/ signing/
COPY witness/ witness/
COPY deploy/ deploy/
RUN useradd --system --uid 10001 --no-create-home acc
USER 10001
CMD ["python", "-B", "-m", "deploy.entry", "approval-gate"]
