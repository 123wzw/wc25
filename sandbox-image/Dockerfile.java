FROM openjdk:17-jdk-slim-bookworm

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    tini \
    strace \
    ltrace \
    procps \
    util-linux \
    bash \
    && rm -rf /var/lib/apt/lists/* && \
    apt-get clean

RUN groupadd -g 1000 sandbox && \
    useradd -u 1000 -g sandbox -m -d /sandbox sandbox && \
    mkdir -p /sandbox/code /sandbox/tmp && \
    chown -R 1000:1000 /sandbox && \
    chmod 755 /sandbox

WORKDIR /sandbox/code

ENTRYPOINT ["/usr/bin/tini", "--"]

USER sandbox

ENV HOME=/sandbox/tmp

CMD ["bash", "-c", "echo 'Java Sandbox ready'"]
