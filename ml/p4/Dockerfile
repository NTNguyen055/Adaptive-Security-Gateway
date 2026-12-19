FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ASG_ML_MODEL_DIR=/models/p3-benign-run-v3 \
    ASG_ML_HOST=0.0.0.0 \
    ASG_ML_PORT=8090

WORKDIR /app

COPY ml/p4/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY ml/__init__.py /app/ml/__init__.py
COPY ml/p4 /app/ml/p4

EXPOSE 8090

CMD ["python", "-m", "ml.p4.app"]
