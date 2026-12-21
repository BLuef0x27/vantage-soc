# Build context is the repo root: the image needs the shared response catalog in analyst/.
#   docker build -f action_broker/Dockerfile -t vantage-action-broker .
FROM python:3.12-slim

WORKDIR /app
COPY action_broker/requirements.txt action_broker/requirements.txt
RUN pip install --no-cache-dir -r action_broker/requirements.txt

COPY action_broker/ action_broker/
COPY analyst/ analyst/

EXPOSE 8081
CMD ["uvicorn", "action_broker.main:app", "--host", "0.0.0.0", "--port", "8081"]
