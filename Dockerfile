# Demo del panel con datos 100 % ficticios. No escanea nada.
#   docker build -t autohunter-demo .
#   docker run --rm -p 127.0.0.1:8765:8765 autohunter-demo
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN python demo/seed_demo.py
ENV AH_HOME=/app/demo/home AH_BIND=0.0.0.0
EXPOSE 8765
CMD ["python", "dashboard.py", "8765"]
