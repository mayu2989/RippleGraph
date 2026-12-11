# syntax=docker/dockerfile:1
# Local judge image. Use a trusted checkout, never an uploaded project as context.
FROM node:22-bookworm-slim AS node-tools
ARG TYPESCRIPT_VERSION=5.8.3
RUN npm install --global --no-audit --no-fund "typescript@${TYPESCRIPT_VERSION}" \
    && node --version && tsc --version
FROM eclipse-temurin:25-jdk-noble AS java-tools
FROM maven:3.9.11-eclipse-temurin-21 AS maven-tools
FROM python:3.14-slim-trixie AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    JAVA_HOME=/opt/java/openjdk MAVEN_HOME=/opt/maven \
    PATH=/opt/venv/bin:/opt/java/openjdk/bin:/opt/maven/bin:$PATH \
    PYTHONPATH=/app/backend:/app/scripts \
    RIPPLEGRAPH_TYPESCRIPT_MODULE=/usr/local/lib/node_modules/typescript/lib/typescript.js
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libstdc++6 libgcc-s1 zlib1g libatomic1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=node-tools /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=java-tools /opt/java/openjdk /opt/java/openjdk
COPY --from=maven-tools /usr/share/maven /opt/maven
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/typescript/bin/tsc /usr/local/bin/tsc \
    && python -m venv /opt/venv \
    && node --version && tsc --version && java -version && mvn --version
WORKDIR /app
COPY backend/requirements.txt /app/backend/requirements.txt
RUN python -m pip install -r backend/requirements.txt jedi==0.20.0 parso==0.8.8 \
    && python -m pip check
# Runtime source only. The test target adds test files in a separate image.
COPY backend/app/ /app/backend/app/
COPY backend/workers/ /app/backend/workers/
COPY scripts/v2_start_workbench.py scripts/v2_start_container.py /app/scripts/
COPY docs/v2/demo/ /app/docs/v2/demo/
COPY runtime-manifest.json /app/
RUN groupadd --gid 10001 ripplegraph && useradd --uid 10001 --gid 10001 --create-home ripplegraph \
    && mkdir -p /app/backend/data && chown -R ripplegraph:ripplegraph /app/backend/data \
    && chmod -R a+rX /app
ENV HOME=/home/ripplegraph
USER ripplegraph
RUN python scripts/v2_start_container.py --check
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=8s --start-period=120s --retries=5 \
    CMD ["python", "-c", "import json,urllib.request; r=json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/v2/projects/workbench/featured',timeout=6)); assert r['status']=='READY'"]
CMD ["python", "scripts/v2_start_container.py", "--host", "0.0.0.0"]

FROM runtime AS test
USER root
COPY backend/requirements-test.txt /app/backend/requirements-test.txt
RUN python -m pip install -r backend/requirements-test.txt && python -m pip check
COPY backend/tests/ /app/backend/tests/
RUN chmod -R a+rX /app/backend/tests
USER ripplegraph
HEALTHCHECK NONE
CMD ["python", "-m", "pytest", "-q", "-ra", "-p", "no:cacheprovider", "backend/tests/test_release18a5_v2.py", "backend/tests/test_featured_demo_v2.py", "backend/tests/test_judge_ui_v2.py"]

FROM runtime AS submission
