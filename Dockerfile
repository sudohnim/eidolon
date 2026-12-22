# Two images from one file: the scan (default) and the opt-out browser
# automation (--target removal). To move to a newer base, change the digest.
FROM cgr.dev/chainguard/wolfi-base@sha256:2784fca8e78c1f0625487a63bc01b0c86c5fe66c1f3f67ed6bbed48aa6f16200 AS base
RUN apk add --no-cache python-3.12

FROM base AS build
RUN apk add --no-cache uv git curl
ENV UV_PYTHON=/usr/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --no-dev --frozen --no-install-project

# Blackbird is not on PyPI. Review upstream before a change of the commit.
ARG BLACKBIRD_REF=b45505080ef51bb3ef52dc29879ee6bef31e5b94
RUN git clone -q https://github.com/p1ngul1n0/blackbird /opt/blackbird \
    && git -C /opt/blackbird checkout -q "${BLACKBIRD_REF}" \
    && rm -rf /opt/blackbird/.git

# Nikto needs XML::Writer at start, and Wolfi has no package for either
ARG NIKTO_REF=d201dac320fc5187eac75e723dd07a716196ec5a
ARG XML_WRITER_SHA256=73c8f5bd3ecf2b350f4adae6d6676d52e08ecc2d7df4a9f089fa68360d400d1f
RUN git clone -q https://github.com/sullo/nikto /tmp/nikto \
    && git -C /tmp/nikto checkout -q "${NIKTO_REF}" \
    && mv /tmp/nikto/program /opt/nikto && cp /tmp/nikto/COPYING* /opt/nikto \
    && curl -fsSo /tmp/xml.tgz https://cpan.metacpan.org/authors/id/J/JO/JOSEPHW/XML-Writer-0.900.tar.gz \
    && echo "${XML_WRITER_SHA256}  /tmp/xml.tgz" | sha256sum -c \
    && mkdir -p /opt/nikto/lib/XML \
    && tar -xzOf /tmp/xml.tgz XML-Writer-0.900/Writer.pm > /opt/nikto/lib/XML/Writer.pm \
    && printf '#!/bin/sh\nPERL5LIB=/opt/nikto/lib exec perl /opt/nikto/nikto.pl "$@"\n' > /opt/nikto/nikto \
    && chmod 755 /opt/nikto/nikto

COPY . .
RUN uv sync --no-dev --frozen && .venv/bin/python bin/patch-ghunt.py

FROM build AS build-removal
RUN uv sync --no-dev --frozen --extra removal

# World-writable, because bin/run.sh runs the image with the uid of the user
FROM base AS runtime
RUN install -d -m 1777 /app/output /opt/blackbird/results /opt/blackbird/logs \
    /home/nonroot/.malfrats /home/nonroot/.malfrats/ghunt \
    && chmod 1777 /home/nonroot
ENV HOME=/home/nonroot PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER 65532:65532

FROM runtime AS removal
USER root
RUN apk add --no-cache chromium
USER 65532:65532
ENV CHROMIUM_PATH=/usr/bin/chromium
COPY --from=build-removal /app /app
ENTRYPOINT ["/app/.venv/bin/python", "bin/removal.py"]

FROM runtime AS scan
USER root
# The copy drops the file capabilities, which a container without them refuses
RUN apk add --no-cache nmap perl perl-net-ssleay perl-io-socket-ssl \
    && cp /usr/bin/nmap /tmp/nmap && mv /tmp/nmap /usr/bin/nmap \
    && ln -s /opt/nikto/nikto /usr/bin/nikto
USER 65532:65532
COPY --from=build /opt/blackbird /opt/blackbird
COPY --from=build /opt/nikto /opt/nikto
COPY --from=build /app /app
ENTRYPOINT ["/app/.venv/bin/python", "-m", "eidolon.main"]
