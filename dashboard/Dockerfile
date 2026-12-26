# The read-only dashboard service: Python standard library only, no dependencies, no secrets.
FROM python:3.13.18-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY dashboard/ dashboard/
RUN useradd --system --uid 10001 --no-create-home dashboard
USER 10001
CMD ["python", "-B", "-m", "dashboard.server", "--hosted"]
