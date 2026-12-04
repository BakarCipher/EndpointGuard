FROM node:24-alpine AS frontend
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY index.html tsconfig.json vite.config.ts ./
COPY frontend ./frontend
RUN npm run build

FROM python:3.13-slim
WORKDIR /app
COPY requirements.lock.txt ./
RUN pip install --no-cache-dir -r requirements.lock.txt
RUN useradd --create-home --uid 10001 endpointguard
COPY backend ./backend
COPY alembic.ini ./
COPY scripts/promote_admin.py ./scripts/promote_admin.py
COPY --from=frontend /app/dist ./dist
USER endpointguard
EXPOSE 8000
CMD ["sh", "-c", "python -m alembic upgrade head && python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
