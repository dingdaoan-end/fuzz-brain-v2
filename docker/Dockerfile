# Build stage: OSS-Fuzz base images ship clang, libFuzzer and all sanitizers,
# which is exactly the toolchain the paper's backend uses (§2.1, §4).
FROM gcr.io/oss-fuzz-base/base-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

# The orchestrator is Python; the fuzzing runtime is C and is compiled per target
# at scan time, so only the Python side is installed here.
RUN python3 -m venv /opt/fb2 \
    && /opt/fb2/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/fb2/bin/pip install --no-cache-dir fastmcp pytest
ENV PATH="/opt/fb2/bin:${PATH}"

# DockerRunner bind-mounts the host work root at /src; nothing is copied in.
WORKDIR /src

# Point the engine at libFuzzer: with clang present it is preferred over the
# built-in engine, which removes the paper's only toolchain deviation.
ENV FB2_BACKEND=docker
ENV FB2_FUZZ_ENGINE=auto

CMD ["bash"]
