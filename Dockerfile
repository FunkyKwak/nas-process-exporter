FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir prometheus-client==0.21.1

COPY exporter.py .

EXPOSE 9105

CMD ["python", "-u", "exporter.py"]