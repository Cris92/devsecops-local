FROM python:3.12-slim-bookworm
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/')"
USER 10001
CMD ["python", "-m", "http.server"]
