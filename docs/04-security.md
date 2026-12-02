# Security
Assets: log contents (account names, IPs), report integrity. Threat: hostile data inside logs.

| STRIDE | Abuse case | Control | Evidence |
|---|---|---|---|
| Tampering | Raw log edited by the tool | input opened read-only, never written | `test_unsorted_rows_..._not_modified` |
| Information disclosure / XSS | `<script>` in account name runs in the report | Jinja2 autoescape | `test_script_tag_...`, full pipeline test |
| Tampering | Formula injection when `alerts.csv` is opened in a spreadsheet | cells starting with `= + - @` get a leading `'` | `test_csv_formula_injection_...` |
| Denial of service | Huge input file | 50 MB limit (`MAX_BYTES`) | `test_size_limit` |
| Denial of service | Malformed or empty input | row-level errors, empty-file handling | `test_empty_file_runs`, parser tests |
| Spoofing of results | Labels leak into features | labels in a separate file, joined after features | `test_labels_never_in_features` |
