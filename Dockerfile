FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt
COPY . .
RUN mkdir -p /app/instance && chown -R appuser:appgroup /app
USER appuser
CMD ["sh", "-c", "flask --app run:app init-db && exec gunicorn run:app --bind 0.0.0.0:${PORT:-10000} --workers 2 --threads 4 --timeout 120"]
