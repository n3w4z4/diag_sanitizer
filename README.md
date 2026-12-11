# diag_sanitizer v0.16 — standalone prototype

Offline Splunk diagnostic sanitizer using only the Python standard library. The SOC Prime LogTotal engine, Node.js, npm and JavaScript audit helper are no longer required. This is a new engine, not a feature-equivalent replacement for SOC Prime. Review every archive before external release.

## Requirements and installation

- Linux, Bash, Python 3.7 or newer (3.7 syntax/API baseline; tested on Python 3.13 only). Prefer a security-supported Python release. No pip packages or network access required.
- Optional `ansible-inventory` for native inventory resolution; use `--inventory-json` to avoid that dependency.

```bash
chmod +x install.sh
./install.sh
# Or select a different interpreter:
PYTHON_BIN=python3.9 ./install.sh
```

The installer checks Python, imports the application, creates a random 256-bit hex key with permissions 0600, and preserves an existing valid key without prompting. `--offline` is accepted for compatibility; all installation is offline. `--key-file PATH` selects a different key, and `--rotate-key` explicitly requests rotation with confirmation. Existing keys can be reused, but pseudonyms differ from previous SOC Prime releases. Never commit keys or original diagnostics.

## Usage

```bash
python3 sanitize_diag.py --input-dir diags --output-dir sanitized_diags \
  --config config.json --key-file anonymization.key \
  --indexes-conf indexes.conf -i inventory.yml \
  --discovery-report discovery.private.json --redaction-report \
  --fail-on-residual --workers 4
```

Single archive: replace the input/output directory options with `original.tar.gz sanitized.tar.gz`. The `--cli` option has been removed. `--timeout SECONDS` enables a per-file deadline (default 0, disabled). The parent polls worker deadlines while collecting results; an overdue worker is terminated and replaced. A late result is discarded, and timed-out files are omitted, never copied raw. The deadline covers worker startup/dispatch, path and content sanitization, verification and serialization; parent archive I/O is outside the deadline and can delay enforcement. Unexpected worker failures abort the archive rather than publish incomplete results. Use trusted, bounded custom expressions. Output destinations must be new and distinct, including private reports. Use unique filenames per execution. `--debug-log debug.private.log` captures private exceptions. `--verify` writes residual reports; `--fail-on-residual` implies verification and blocks publication if a known residual is detected. Batch archives remain sequential, and bounded file processing uses persistent worker processes within each archive. Default is one worker; maximum 32. `--max-mib`, `--max-total-mib`, `--max-members`, `--progress-interval` and `--quiet` remain available. Default eligible extensions are `.log` and `.conf`; binary/unsupported/oversized files and selected sensitive paths are excluded, not copied. Use `--help` for details.

## Configuration

`config.json` provides defaults. `inventory_discover_hosts` defaults to true; set false to import domains without inventory hostname terms. `inventory_discover_domains` remains opt-in. `domains` lists explicit DNS suffixes; `sensitive_terms` lists explicit literals. Inventory domain exclusions and custom variable lists are supported. Index discovery imports custom stanza names and excludes standard/internal indexes. `rules` selects built-in heuristic categories (`secrets`, `sessionCookies`, `ips`, `hosts`, `users`, `paths`); these names do not imply SOC Prime coverage. `aggressive: true` is rejected because there is no equivalent implementation. Custom rules use Python regex syntax, not JavaScript; review and migrate patterns before use. Example:

```json
{"custom_rules":[{"id":"employeeIdentifiers","label":"Employee IDs","description":"Internal IDs","mode":"pseudo","token":"EMPLOYEE","patterns":["\\bEMP[0-9]{6}\\b"]}]}
```

Dry run:

```bash
python3 sanitize_diag.py --dry-run --config config.json --key-file anonymization.key \
  -i inventory.yml --show-discovered-domains --show-rules \
  --discovery-report preflight.private.json
```

## Engine and limitations

HMAC-SHA256 with a 96-bit displayed digest provides deterministic pseudonyms within a rule/token namespace. Known DNS suffixes are matched separately from hostnames. Credentials and email heuristics run before domain/literal replacement. IP candidates are validated with `ipaddress`. Other heuristics include MAC addresses, context-marked hosts/users, cookies, credentials and home-directory names. Some built-ins redact complete assignments rather than only values; this can reduce diagnostic utility. Unknown FQDNs, uncommon secret formats, non-PEM multiline secrets, quoted/encoded values and other sensitive information can be missed. Custom pattern overlap and generated-token recognition can also affect coverage. Verification uses the configured detection engine, not an independently comprehensive scanner. Do not equate no known residuals with safety. Private reports may contain original values, credentials, paths and inventory information; never share them with Support. Review archive paths, content, exclusions and reports before external release. No guaranteed performance improvement or compatibility with SOC Prime pseudonyms. No real-world coverage benchmark yet.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Fourteen standalone tests exercise deterministic pseudonyms, domain/host overlap, credential examples, domain-only inventory, two-worker archive processing with reports, offline installer/key preservation, completion-order collection, deadline omissions, replacement worker recovery and report accounting, stateful PEM redaction, inline mappings, detection-only verification and explicit file scope. Legacy mock SOC Prime tests are retained in `legacy_tests/` as historical references and are not compatible with this engine. Python 3.7 grammar checked; runtime tests performed on 3.13 only.

## v0.15 progress and performance

```bash
python3 sanitize_diag.py --input-dir diags --output-dir sanitized_diags_v15 \
  --config config.json --key-file anonymization.key --workers 4 \
  --timeout 180 --progress-interval 1 --show-active-paths \
  --redaction-report --verify
```

Worker lines show original uncompressed member size and wall time since dispatch. By default file IDs replace original paths; `--show-active-paths` deliberately exposes sensitive paths in local terminal output. Never share that terminal log. `--quiet` suppresses progress. The metadata pass counts candidate files and their uncompressed bytes, including candidates later skipped for size or encoding. Byte progress represents resolved candidates (including timed-out/skipped files), not bytes sanitized successfully. Aggregate throughput counts only successfully sanitized input bytes divided by elapsed archive time. Worker elapsed time includes path sanitization and enabled audits; per-file throughput is based on that rounded duration (minimum denominator 1 ms). Replacement counts cover content, not path replacements. Files may be written in completion order; reports are sorted by original member ID. Persistent worker slots use private temporary input/result files rather than large IPC payloads; disk usage and I/O can increase. Temporary deletion is not secure erasure. No raw timed-out file is published. Timeout reports contain original paths and must remain private. Unexpected errors abort the current archive, with exception details available through `--debug-log`; no completed per-file report is guaranteed on fatal failure. No real-world speedup has yet been measured.


## v0.16 streaming engine

Default rules now run sequentially on each physical text line. Input archives are still traversed once for metadata and once for extraction, but members are staged and validated in bounded chunks; workers read the staged text line-by-line and write sanitized output to private temporary files. Rule compilation is per worker. Line terminators are preserved for ordinary lines. Explicit file-scope custom rules buffer the line-sanitized file and run afterwards; this is an exception to streaming and can increase memory and runtime. Very long lines, accumulated mappings and residual reports also increase memory. No generic CSV/JSON/XML structural parsing is implemented; the existing default .log/.conf filter is unchanged.

Private PEM/OpenSSH/PGP key blocks are replaced with a fixed `[REDACTED_PRIVATE_KEY]` marker when `secrets` is enabled. Matching end labels are required; mismatched endings are ignored. Unterminated blocks redact to EOF and produce an `unterminated_private_key` warning in the per-file report. Same-line keys and surrounding text are supported. Raw PEM payloads are not stored in mappings. Encoded/escaped or nonstandard key formats and other multiline secrets can still escape detection. Public certificate blocks are not automatically removed by this feature.

Redaction mappings now come directly from replacement operations. `--redaction-report` alone does not run verification. `--verify` checks sanitized lines without generating pseudonyms or replacing text; explicit file scope requires a further scan of final buffered content. Verification checks final paths too, but path replacements are not counted in content mappings. Report `values.replaced` is the actual replacement count, not an independent count of original occurrences; `before` and `net_reduction` are null, and `after` is null unless verification is enabled. The verification report's legacy `before` field refers to recorded content replacements, not a complete original scan. As before, verification is not independent proof of coverage. Strict mode blocks known residuals but does not block all warnings or excluded files. Review omissions and warnings. Built-in prefilters avoid unnecessary regex calls; custom rules may set `prefilter` to an exact case-sensitive prerequisite substring, only when every intended match is guaranteed to contain it (otherwise omit it). Custom `scope` is `line` (default) or `file`; arbitrary block scope and file-extension selectors are not implemented. Patterns relying on cross-line matches must opt in to file scope. Line anchors now refer to each physical line; pseudonyms and overlap behavior can differ from v0.15. Generated tokens are protected from later rules. Raw sensitive values may appear in private reports/debug files, and staged raw data remains on local disk until cleanup.

Use `--profile` to add per-file `profile_seconds` keyed by `sanitize:RULE` and `verify:RULE` to the ordinary JSON report. These measure rule execution, not total time; PEM handling, file I/O, path checking, process startup and compression are not separately profiled. Profiling adds overhead.

```bash
python3 sanitize_diag.py --input-dir diags --output-dir sanitized_diags_v16 \
  --config config.json --key-file anonymization.key --workers 4 \
  --timeout 180 --show-active-paths --profile --redaction-report --verify
python3 benchmark.py --mib 25 --redaction-report --verify --profile
```

The benchmark uses synthetic repeated logs and a small policy, not production data. Compare the same original diagnostic and policy across versions for a representative end-to-end benchmark. No runtime improvement is guaranteed.
