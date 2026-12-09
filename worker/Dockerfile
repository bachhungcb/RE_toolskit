FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends file binutils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY triage ./triage
COPY behaviors ./behaviors
COPY common.py main.py ./

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "-u", "main.py"]
