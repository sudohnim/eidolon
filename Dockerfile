# To move to a newer base, change the digest.
FROM cgr.dev/chainguard/wolfi-base@sha256:2784fca8e78c1f0625487a63bc01b0c86c5fe66c1f3f67ed6bbed48aa6f16200 AS base
RUN apk add --no-cache python-3.12

FROM base AS build
RUN apk add --no-cache uv git
ENV UV_PYTHON=/usr/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --no-dev --frozen --no-install-project

# Blackbird is not on PyPI. Review upstream before a change of the commit.
ARG BLACKBIRD_REF=b45505080ef51bb3ef52dc29879ee6bef31e5b94
RUN git clone -q https://github.com/p1ngul1n0/blackbird /opt/blackbird \
    && git -C /opt/blackbird checkout -q "${BLACKBIRD_REF}" \
    && rm -rf /opt/blackbird/.git

COPY . .
RUN uv sync --no-dev --frozen && .venv/bin/python bin/patch-ghunt.py

# World-writable, because bin/run.sh runs the image with the uid of the user
FROM base AS scan
RUN install -d -m 1777 /app/output /home/nonroot/.malfrats /home/nonroot/.malfrats/ghunt \
    && chmod 1777 /home/nonroot
ENV HOME=/home/nonroot PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER 65532:65532
COPY --from=build /opt/blackbird /opt/blackbird
COPY --from=build /app /app
ENTRYPOINT ["/app/.venv/bin/python", "-m", "eidolon.main"]
