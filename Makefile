.PHONY: all vmlinux generate build test lint clean

all: generate build

# Regenerate vmlinux.h from the running kernel's BTF (do this inside the lab VM too).
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/trace/bpf/vmlinux.h

generate:
	go generate ./internal/trace/...

build:
	go build -o bin/stillsuit ./cmd/stillsuit

test:
	go test ./...

lint:
	go vet ./...
	staticcheck ./...

clean:
	rm -rf bin internal/trace/tracer_*_bpfel.*

# ---- lab VM (guide §16). Samples and live scans only ever run inside it.
LAB = lab@$(shell lab/vm/ip.sh)
LABSSH = ssh -i ~/.ssh/stillsuit_lab -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new

.PHONY: lab-vm lab-sync lab-build lab-ssh lab-up lab-check lab-fixtures lab-determinism lab-watch lab-unwatch lab-status
lab-vm:      ; lab/vm/create.sh
lab-sync:    ; rsync -a --delete -e "$(LABSSH)" --exclude .git --exclude eval/.venv --exclude bin ./ $(LAB):stillsuit/
lab-ssh:     ; $(LABSSH) $(LAB)
lab-build: lab-sync ; $(LABSSH) $(LAB) 'cd stillsuit && go build -o bin/stillsuit ./cmd/stillsuit && sudo lab/tracerd.sh'
lab-up:    lab-build ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/up.sh'
lab-check: lab-build ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/check.sh'
# week-3 gate (guide §24): every fixture gets its expected tier; 20 popular packages are deterministic
lab-fixtures: lab-build ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/fixtures.sh -p'
lab-determinism: lab-build ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/determinism.sh -j 3 $$(grep -v "^[#]" lab/popular20.txt)'
# live watching = the 48 h soak (guide §17, §23)
lab-watch:   lab-build ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/watch.sh start'
lab-unwatch: ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/watch.sh stop'
lab-status:  ; $(LABSSH) $(LAB) 'cd stillsuit && sudo lab/watch.sh status && sudo lab/watch.sh log 20'
