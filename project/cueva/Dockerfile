# ClinicaDesk — AI-integrated clinical ticket & triage portal (CMP-5006 Capstone).
# Stdlib-only (http.server + sqlite3 + urllib.request): zero PyPI dependencies,
# tiny image, auditable code, and zero supply-chain surface (week 8).
#
# Build:
#   docker build -t clinicadesk:local .
#
# Run v1-vulnerable (localhost-only, for self-attack & peer red-team):
#   docker run --rm -p 127.0.0.1:8010:8000 \
#     --add-host=host.docker.internal:host-gateway \
#     -e CLINICADESK_MODE=vulnerable \
#     clinicadesk:local
#
# Run v2-hardened (localhost-only, all controls enabled):
#   docker run --rm -p 127.0.0.1:8011:8000 \
#     --add-host=host.docker.internal:host-gateway \
#     -e CLINICADESK_MODE=hardened \
#     clinicadesk:local

FROM python:3.12-slim

WORKDIR /app
COPY app/ /app/app/

# Non-root user inside the container (defense-in-depth).
RUN useradd --create-home --uid 10001 appuser
USER appuser

ENV PORT=8000 \
    CLINICADESK_MODE=vulnerable \
    CLINICADESK_BACKEND=auto \
    OLLAMA_URL=http://host.docker.internal:11434 \
    CLINICADESK_MODEL=qwen2.5:3b

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["python", "-m", "app.clinicadesk_app"]
