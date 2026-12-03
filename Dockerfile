FROM python:3.11.11-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PORT=7860
WORKDIR /opt/ace
COPY backend/requirements.txt /tmp/backend-requirements.txt
COPY frontend/requirements.txt /tmp/frontend-requirements.txt
RUN python -m pip install --no-cache-dir torch==2.14.1+cpu --index-url https://download.pytorch.org/whl/cpu \
 && python -m pip install --no-cache-dir -r /tmp/backend-requirements.txt -r /tmp/frontend-requirements.txt
COPY backend/ /opt/ace/backend/
COPY frontend/ /opt/ace/frontend/
COPY start.sh /opt/ace/start.sh
RUN useradd --uid 1000 --create-home ace && mkdir -p /opt/ace/models && chown -R ace:ace /opt/ace && chmod +x /opt/ace/start.sh
USER ace
EXPOSE 7860
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7860/healthz', timeout=3)" || exit 1
CMD ["/opt/ace/start.sh"]
