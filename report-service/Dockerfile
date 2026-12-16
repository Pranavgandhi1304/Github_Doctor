FROM python:3.12-slim

WORKDIR /app
RUN addgroup --gid 10001 appgroup && adduser --uid 10001 --gid 10001 --disabled-password --gecos "" appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY tests ./tests

RUN chown -R 10001:10001 /app
USER 10001:10001

EXPOSE 8006
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8006"]
