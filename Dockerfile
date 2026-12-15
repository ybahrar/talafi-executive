FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py schema.py index.html ./
ENV SNAPSHOT_DB=/data/snapshot.sqlite3
RUN mkdir /data
EXPOSE 8080
CMD ["gunicorn","--bind","0.0.0.0:8080","app:app"]
