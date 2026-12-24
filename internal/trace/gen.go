package trace

// Generates Go bindings for bpf/tracer.bpf.c. Run via `make generate`.
//go:generate go tool bpf2go -tags linux -target amd64 tracer bpf/tracer.bpf.c -- -I./bpf
