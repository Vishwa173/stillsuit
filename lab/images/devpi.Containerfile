# devpi-server: caching PyPI proxy for the sandbox (guide §10.4). Index: /root/pypi/+simple/
FROM docker.io/library/python:3.12-slim
RUN pip install --no-cache-dir devpi-server
VOLUME /data
EXPOSE 3141
CMD ["sh", "-c", "[ -e /data/.serverversion ] || devpi-init --serverdir /data; exec devpi-server --host 0.0.0.0 --port 3141 --serverdir /data --request-timeout 120"]
