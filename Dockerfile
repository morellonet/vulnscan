# syntax=docker/dockerfile:1.7

# Base images default to Docker Hardened Images (dhi.io).
# Community contributors without dhi.io credentials can override them, e.g.:
#   docker build --build-arg PYTHON_RUNTIME=python:3.13-alpine \
#     --build-arg PYTHON_BUILD=python:3.13-alpine \
#     --build-arg GRYPE_IMAGE=anchore/grype:latest --build-arg GRYPE_BIN=/grype \
#     --build-arg SYFT_IMAGE=anchore/syft:latest --build-arg SYFT_BIN=/syft .
ARG PYTHON_RUNTIME=dhi.io/python:3-alpine3.23
ARG PYTHON_BUILD=dhi.io/python:3-alpine3.23-dev
ARG DOCKER_CLI_IMAGE=docker:cli
ARG GRYPE_IMAGE=dhi.io/grype:0-alpine3.23
ARG SYFT_IMAGE=dhi.io/syft:1-alpine3.23
ARG GRYPE_BIN=/usr/bin/grype
ARG SYFT_BIN=/usr/bin/syft

FROM ${PYTHON_RUNTIME} AS runtime

# --- Build stage ----------------------------------------------------------
# Only used for things the shell-less runtime can't do itself: timezone data
# and pre-created, 65532:1000-owned mount points (a new named volume inherits
# the ownership of the image directory it is mounted over).
FROM ${PYTHON_BUILD} AS build
USER root

RUN apk add --no-cache tzdata \
 && mkdir -p /out/grype-db /out/work /out/cache/sboms /out/data /out/config /out/stacks \
 && chmod 0775 /out/grype-db /out/work /out/cache /out/cache/sboms /out/data /out/config /out/stacks

# The docker CLI comes from Alpine's docker-cli package, not the docker:cli
# image: that binary's Go build info names its main module
# github.com/docker/cli/cmd/docker with no version, so grype can never match a
# Docker CLI advisory against it. The apk package is identified exactly and
# covered by Alpine's security data. Only the packages the runtime lacks are
# added, and their records merged into its apk database.
COPY --from=runtime /lib/apk/db/installed /runtime-installed
RUN apk add --no-cache --root /r --initdb --keys-dir /etc/apk/keys \
        --repositories-file /etc/apk/repositories --no-scripts docker-cli \
 && sed -n 's/^P://p' /runtime-installed | sort > /have \
 && awk 'NR==FNR { have[$0]; next } \
         FNR==1  { RS = ""; ORS = "\n\n" } \
         { match($0, /(^|\n)P:[^\n]*/); p = substr($0, RSTART, RLENGTH); \
           sub(/^\n?P:/, "", p); if (!(p in have)) print }' \
        /have /r/lib/apk/db/installed > /extra-installed \
 && awk '/^F:/ { d = substr($0, 3) } /^R:/ { print d "/" substr($0, 3) }' \
        /extra-installed > /files \
 && mkdir -p /apk/lib/apk/db \
 && tar -C /r -cf - -T /files | tar -C /apk -xf - \
 && cat /runtime-installed /extra-installed > /apk/lib/apk/db/installed

# Static Go binaries. `docker build --pull` refreshes these to the latest
# release. Their Go build info carries proper main-module versions, so grype
# can match advisories against them.
FROM ${DOCKER_CLI_IMAGE} AS docker-cli
FROM ${GRYPE_IMAGE} AS grype
FROM ${SYFT_IMAGE} AS syft

# --- Runtime stage --------------------------------------------------------
FROM ${PYTHON_RUNTIME}
ARG GRYPE_BIN=/usr/bin/grype
ARG SYFT_BIN=/usr/bin/syft

COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /apk/ /
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/libexec/docker/cli-plugins/docker-compose
COPY --from=grype ${GRYPE_BIN} /usr/local/bin/grype
COPY --from=syft ${SYFT_BIN} /usr/local/bin/syft
COPY --from=build --chown=65532:1000 /out/ /

COPY vulnscan.py /app/vulnscan.py

ENV VULNSCAN_CONFIG=/config/vulnscan.ini \
    DOCKER_CONFIG=/docker \
    GRYPE_DB_CACHE_DIR=/grype-db \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_VALIDATE_BY_HASH_ON_START=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    TMPDIR=/work \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="vulnscan" \
      org.opencontainers.image.description="Daily grype vulnerability scan of compose-file and running container images, with HTML report and email summary" \
      org.opencontainers.image.source="https://github.com/morellonet/vulnscan" \
      org.opencontainers.image.licenses="MIT"

USER 65532:1000
WORKDIR /app
ENTRYPOINT ["python3", "/app/vulnscan.py"]
CMD ["schedule"]
