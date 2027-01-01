.PHONY: bpf build test package-chromebook clean

BPF_CLANG ?= clang
BPF_ARCH_INC := -I/usr/include/$(shell uname -m)-linux-gnu
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 $(BPF_ARCH_INC)

bpf: internal/ebpfctrl/moderator_bpfel.o

internal/ebpfctrl/moderator_bpfel.o: bpf/moderator.bpf.c
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

build: bpf
	go build -o bin/moderator ./cmd/moderator

test: bpf
	go test -v -race ./...

package-chromebook:
	mkdir -p chromebook-extension/dist
	cd chromebook-extension && zip -r dist/moderator-chromebook-extension.zip manifest.json managed_schema.json background.js content.js blocked.html blocked.js popup.html popup.js icons/

clean:
	rm -rf bin internal/ebpfctrl/moderator_bpfel.o chromebook-extension/dist
