FROM python:3.11-slim

# 安全工具：tini作为init进程、strace/ltrace用于调试、procps提供ps工具
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    tini \
    strace \
    ltrace \
    procps \
    util-linux \
    && rm -rf /var/lib/apt/lists/* && \
    apt-get clean

# 预安装一些用户常用但相对安全的包
RUN pip install --no-cache-dir \
    numpy \
    pandas \
    cryptography

# 创建低权限用户和沙箱目录
RUN groupadd -g 1000 sandbox && \
    useradd -u 1000 -g sandbox -m -d /sandbox sandbox && \
    mkdir -p /sandbox/code /sandbox/tmp && \
    chown -R 1000:1000 /sandbox && \
    chmod 755 /sandbox

WORKDIR /sandbox/code

# tini作为PID 1进程，负责正确回收僵尸子进程
ENTRYPOINT ["/usr/bin/tini", "--"]

USER sandbox

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/sandbox/code \
    PIP_NO_CACHE_DIR=1 \
    HOME=/sandbox/tmp

# 默认启动命令（真正执行时会被docker run command覆盖）
CMD ["python3", "-c", "print('Sandbox ready')"]
