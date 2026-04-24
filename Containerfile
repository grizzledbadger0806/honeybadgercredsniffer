FROM alpine:3.20

RUN apk add --no-cache \
    python3 py3-pip \
    build-base libffi-dev

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --break-system-packages -r requirements.txt

COPY app /app/app

EXPOSE 2014

CMD ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "2014"]