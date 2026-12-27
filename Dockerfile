FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY rules ./rules
COPY frontend ./frontend
RUN useradd --system noxguard && mkdir /data && chown noxguard /data
USER noxguard
WORKDIR /app/backend
ENV NOXGUARD_DATABASE_URL=sqlite:////data/noxguard.db NOXGUARD_ENVIRONMENT=production
EXPOSE 8000
CMD ["sh", "-c", "python -m alembic upgrade head && exec python -m uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --ssl-certfile /certs/server.crt --ssl-keyfile /certs/server.key"]
