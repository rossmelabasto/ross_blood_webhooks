# The compiler is pre-alpha, so it stays in a container, pinned by version and checksum.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl clang lld libc6-dev \
  && rm -rf /var/lib/apt/lists/*
ARG BLOOD_VERSION=0.0.26
ARG BLOOD_SHA256=48d8559540831112ae35d5699db990eec5176566eee8e3ac29505fd34e62c1e6
RUN curl -fsSLo /tmp/blood.tar.gz https://github.com/anomalyco/blood/releases/download/v${BLOOD_VERSION}/blood-${BLOOD_VERSION}-linux-x86_64.tar.gz \
  && echo "${BLOOD_SHA256}  /tmp/blood.tar.gz" | sha256sum -c - \
  && mkdir /opt/blood && tar -xzf /tmp/blood.tar.gz -C /opt/blood && rm /tmp/blood.tar.gz \
  && ln -s "$(find /opt/blood -maxdepth 2 -name blood -type f | head -1)" /usr/local/bin/blood
RUN useradd --create-home --uid 1000 dev
USER dev
WORKDIR /work
