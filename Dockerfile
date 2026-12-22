FROM node:24-bookworm-slim AS ui
WORKDIR /ui
RUN npm install -g pnpm@11.25.0
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ .
RUN pnpm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 SENTINEL_DB=/var/lib/sentinel/incidents.sqlite3
WORKDIR /app
COPY backend/requirements.txt backend/
RUN pip install --no-cache-dir -r backend/requirements.txt && useradd --system --create-home sentinel && mkdir /var/lib/sentinel && chown sentinel /var/lib/sentinel
COPY backend/ backend/
COPY data/ data/
COPY evaluations/ evaluations/
COPY --from=ui /ui/dist frontend/dist
USER sentinel
EXPOSE 8000
CMD ["python","-m","uvicorn","backend.app.main:app","--host","0.0.0.0","--port","8000","--no-access-log"]
