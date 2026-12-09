# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This software may be used and distributed according to the terms of the
# GNU General Public License version 2.

FROM debian:trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        bpftool clang g++ libbpf-dev libfmt-dev libgflags-dev make \
        nlohmann-json3-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile .
COPY bpfdns bpfdns
RUN make build/dns_loader \
    && install -m 755 bpfdns/k8s/service_watcher.py build/service_watcher

FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        libbpf1 libfmt10 libgflags2.2 python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/dns_loader /src/build/service_watcher /usr/local/bin/
