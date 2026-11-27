FROM python:3.9-slim

RUN useradd -m appuser
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p data && chown -R appuser:appuser /app

USER appuser

CMD ["python", "main.py"]