# AGENTS.md

lminspect is a Go intercepting HTTP/HTTPS proxy with the lmcode scripting DSL and credential redaction of recorded traffic.

Start at durable-memory/index.md for architecture, DSL, parity notes, and status.

- Build and test: `go test ./...`, `go vet ./...`, `./test.sh`
- Redaction guard: `python scripts/test-sanitize-mutation.py`
- Capture import check: `LMMOCK_SOURCE=<lmmock checkout> python scripts/check-capture-import.py`
- Never commit secrets or real credentials; fixtures must be synthetic.

## Relationships

```repo-map
repo: lmctl-ai/lminspect
depends_on: lmctl-ai/lmcode-go, lmctl-ai/lmctl
tests: lmctl-ai/lmmock   # redaction workflow
```
