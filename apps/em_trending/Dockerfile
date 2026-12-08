# Build from the repository root:  docker compose -f apps/em_trending/docker-compose.yml up --build
FROM python:3.12-slim
WORKDIR /srv
RUN pip install --no-cache-dir "psycopg[binary]>=3.1" "pyjwt[crypto]>=2.8" "fastapi>=0.110" "uvicorn>=0.29" "jinja2>=3.1"
COPY src/part11core /srv/part11core
COPY apps/em_trending/em_trending /srv/em_trending
ENV PYTHONPATH=/srv PYTHONUNBUFFERED=1
RUN useradd --system --no-create-home emdemo
USER emdemo
CMD ["sh", "-c", "python -m em_trending setup --if-missing --admin-dsn \"$ADMIN_DSN\" && python -m em_trending serve --host 0.0.0.0 --port 8000 --dsn \"$APP_DSN\""]
