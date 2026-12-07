FROM python:3.12-slim
# ping is voor de (optionele) bereikbaarheidscontrole van NetMap
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080
# De portal start NetMap zelf als interne dienst (127.0.0.1:8102); één container voor alles.
CMD ["gunicorn", "-b", "0.0.0.0:8080", "app:app"]
