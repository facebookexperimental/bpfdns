# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This software may be used and distributed according to the terms of the
# GNU General Public License version 2.

CLANG ?= clang
# Debian has bpftool only in /usr/sbin, which is not on the PATH of normal users.
BPFTOOL ?= $(or $(shell command -v bpftool 2>/dev/null),/usr/sbin/bpftool)
ifneq ($(filter default undefined,$(origin CXX)),)
CXX := c++
endif
PKG_CONFIG ?= pkg-config
OUT ?= build

BPF_CFLAGS ?= -g -O2
CXXFLAGS ?= -g -O2 -Wall

# -target bpf drops the host's multiarch include directories (needed for
# asm/types.h), so add them back after clang's own.
BPF_SYS_INCLUDES := $(shell $(CLANG) -v -E - </dev/null 2>&1 | \
	sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')
LIBBPF_LDLIBS := $(shell $(PKG_CONFIG) --libs libbpf 2>/dev/null || echo -lbpf)

BPF_HEADERS := $(addprefix bpfdns/,dns.csum.h dns.helpers.h dns.maps.h dns.shared.h dns.types.h)
SKELETONS := $(OUT)/bpfdns/dns.tc.skel.h $(OUT)/bpfdns/dns.xdp.skel.h

.PHONY: all check clean
.SECONDARY:
.DELETE_ON_ERROR:

all: $(OUT)/dns_loader

$(OUT)/bpfdns:
	mkdir -p $@

$(OUT)/bpfdns/%.bpf.o: bpfdns/%.bpf.c $(BPF_HEADERS) | $(OUT)/bpfdns
	$(CLANG) $(BPF_CFLAGS) -target bpf -mcpu=v3 -Wno-address-of-packed-member \
		-Wno-compare-distinct-pointer-types -I. $(BPF_CPPFLAGS) \
		$(BPF_SYS_INCLUDES) -c $< -o $@

$(OUT)/bpfdns/dns.%.skel.h: $(OUT)/bpfdns/dns.%.bpf.o
	$(BPFTOOL) gen skeleton $< name dns_$*_bpf > $@

$(OUT)/dns_loader: bpfdns/dns_loader.cpp bpfdns/dns.shared.h $(SKELETONS)
	$(CXX) -std=c++17 $(CPPFLAGS) -I. -I$(OUT) $(CXXFLAGS) $< -o $@ \
		$(LDFLAGS) $(LIBBPF_LDLIBS) -lgflags -lfmt -pthread

$(OUT)/dns_bpf_test: bpfdns/test/DnsBpfTest.cpp bpfdns/dns.shared.h $(SKELETONS)
	$(CXX) -std=c++17 $(CPPFLAGS) -I. -I$(OUT) $(CXXFLAGS) $< -o $@ \
		$(LDFLAGS) $(LIBBPF_LDLIBS) -lgtest -lgtest_main -pthread

$(OUT)/dns_loader_test: bpfdns/test/DnsLoaderTest.cpp bpfdns/dns_loader.cpp bpfdns/dns.shared.h $(SKELETONS)
	$(CXX) -std=c++17 $(CPPFLAGS) -I. -I$(OUT) $(CXXFLAGS) $< -o $@ \
		-Wl,--wrap=bpf_map_update_elem,--wrap=bpf_map_get_next_key \
		-Wl,--wrap=bpf_map_delete_elem,--wrap=bpf_obj_get_info_by_fd \
		-Wl,--wrap=bpf_map_lookup_elem \
		-Wl,--wrap=bpf_prog_get_fd_by_id,--wrap=bpf_link_update \
		-Wl,--wrap=bpf_obj_get \
		$(LDFLAGS) $(LIBBPF_LDLIBS) -lgflags -lfmt -lgtest -lgtest_main -pthread

check: $(OUT)/dns_loader $(OUT)/dns_loader_test $(OUT)/dns_bpf_test
	$(OUT)/dns_loader_test

clean:
	rm -rf $(OUT)
