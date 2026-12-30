FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home app && mkdir /data && chown app /data
COPY app ./app
USER app
ENV APP_DB=/data/notes.db PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
# 0.0.0.0 is inside the container only. Publish it on 127.0.0.1 (see README).
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
