FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE main.py test_target.py ./
COPY sqmapx ./sqmapx

RUN pip install --upgrade pip \
    && pip install ".[lab]"

CMD ["sqmapx", "--help"]
