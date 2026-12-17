# logsieve

Static, zero-dependency Go CLI for read-only forensic triage of Nginx access logs (`Combined`, `JSON`, `.log.gz`, and `stdin`).

`logsieve` opens log files with `os.O_RDONLY`, records pre- and post-processing SHA-256 hashes, streams lines with bounded memory (`bufio.Reader` + `compress/gzip`), detects six web attack categories mapped to MITRE ATT&CK, and writes deterministic reports in `table`, `jsonl`, `csv`, or `sarif` (v2.1.0).

## Build

Requires Go 1.21+ (tested on Go 1.25).

```bash
# Linux / macOS
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o logsieve ./cmd/logsieve

# Windows (PowerShell)
$env:CGO_ENABLED="0"; go build -trimpath -ldflags="-s -w" -o logsieve.exe ./cmd/logsieve
```

## Usage

```bash
logsieve [flags] <file.log | file.log.gz ... | ->
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-f`, `--format` | `table` | Output format: `table`, `jsonl`, `csv`, `sarif` |
| `-o`, `--output` | `stdout` | Write report to file |
| `-c`, `--config` | built-in | Optional YAML file for detection thresholds |
| `-w`, `--workers` | `NumCPU` | Concurrent worker count for multiple files |
| `-t`, `--timeout` | `0` | Execution timeout (e.g. `30s`, `2m`) |

Example:

```bash
# Triage multiple logs with custom thresholds and export SARIF v2.1.0
./logsieve -f sarif -c testdata/thresholds.yaml -o report.sarif testdata/sample_combined.log testdata/sample_json.log

# Stream from stdin
cat testdata/sample_combined.log | ./logsieve -f table -
```

## Detection Rules

| MITRE / ID | Rules | Trigger |
| :--- | :--- | :--- |
| `T1595.002` | `SCAN-PROBE`, `SCAN-404-BURST` | Sensitive path probes (`/.env`, `/.git/config`, `/wp-login.php`, `/actuator`) or 404 burst per IP. |
| `T1190` | `EXPLOIT-SQLI/XSS/SSTI/CMDI/TRAVERSAL` | SQLi, XSS, SSTI/JNDI, command injection, or path traversal in URI, query, or User-Agent (up to 2x URL-decoded). |
| `T1110.004` | `CRED-STUFFING` | `POST` 401/403 burst to auth endpoints per IP within a sliding window. |
| `T1505.003` | `WEBSHELL-POST`, `WEBSHELL-PARAM` | Script or high-entropy `POST` or shell parameters (`cmd=`, `exec=`) under upload paths. |
| `T1041` | `HTTP-EXFIL-SINGLE`, `HTTP-EXFIL-CUMULATIVE` | Single or cumulative `bytes_sent` spike per IP exceeding thresholds. |
| `WEBHOOK-REPLAY` | `WEBHOOK-REPLAY` | `400`/`401`/`403` followed by `200` on webhook/payment endpoints from the same IP (ignores `500`/`502`/`503` retries). |

## Layout

- `cmd/logsieve/`: CLI entrypoint
- `internal/parser/`: Nginx Combined and JSON parser
- `internal/analyzer/`: 6 deterministic rules and zero-dependency YAML threshold loader
- `internal/engine/`: `os.O_RDONLY` streaming, pre/post SHA-256 verification, worker pool, deterministic sorting
- `internal/report/`: `table`, `jsonl`, `csv`, and `sarif` formatters
- `testdata/`: Labeled synthetic logs and sample `thresholds.yaml`

## Test & Benchmark

```bash
go test -v -count=1 ./...
go test -bench=. -benchmem ./internal/engine
```

Isolated container testbed:

```bash
docker build -t logsieve-testbed .
docker run --rm --network none --cpus="2" --memory="2g" logsieve-testbed /testdata/sample_combined.log /testdata/sample_json.log
```

## Limitations

- Inspects Nginx access log fields only; request and response bodies are out of scope.
- Low-and-slow attacks spread beyond the sliding window can evade stateful thresholds unless tuned in `--config`.
- Pre/post SHA-256 proves files stayed intact during triage, not before acquisition.
