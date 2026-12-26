FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py backup.py run.sh .
RUN chmod +x run.sh
ENV FAMILY_LEDGER_DATA=/data
EXPOSE 8787
CMD ["/app/run.sh"]
