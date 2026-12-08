FROM python:3.12-slim
WORKDIR /srv
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin domi
COPY app ./app
COPY web ./web
COPY attacker_site ./attacker_site
ENV HOST=0.0.0.0 \
    MODEL=qwen2.5:7b \
    PROFILE=redteam \
    DEFENSES=D1,D2,D4,D5,D6 \
    OLLAMA_URL=http://host.docker.internal:11434 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8090 8091
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/api/config', timeout=4)"]
CMD ["python", "-m", "app.server"]
