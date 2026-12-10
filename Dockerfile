# Autessa guardrail for LiteLLM.
#   docker build -t autessa-litellm-guardrail .
#   docker run -p 8080:8080 -e AUTESSA_API_KEY=... -e GUARDRAIL_API_KEY=... autessa-litellm-guardrail
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8080

WORKDIR /app

# Wheels placed in ./wheels are used first (for example the Autessa packages
# until the Autessa packages are on PyPI); everything else comes from PyPI.
COPY wheels/ /tmp/wheels/
COPY pyproject.toml README.md LICENSE ./
COPY autessa_litellm_guardrail/ ./autessa_litellm_guardrail/
RUN pip install --find-links=/tmp/wheels . && rm -rf /tmp/wheels

RUN useradd --create-home --uid 10001 guardrail
USER guardrail

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health', timeout=2)"

CMD ["autessa-litellm-guardrail"]
