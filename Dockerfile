FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
CMD gunicorn -w 1 --threads 16 -b 0.0.0.0:${PORT:-8080} --timeout 120 app:app
