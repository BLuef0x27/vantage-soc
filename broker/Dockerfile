# Build context is the repo root so the image can include mappings/.
#   docker build -f broker/Dockerfile -t vantage-broker .
FROM python:3.12-slim

WORKDIR /app
COPY broker/requirements.txt broker/requirements.txt
RUN pip install --no-cache-dir -r broker/requirements.txt

COPY broker/ broker/
COPY mappings/ mappings/
COPY cockpit/ cockpit/

WORKDIR /app/broker
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
