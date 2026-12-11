# Independent verification (2026-12-11)

Scripts of the verifier's adversarial pass (run from a scratch directory next to a Go probe
built from `../probe_main.go.txt` and the copied `run_sdk.py`):

- `gen_adv.py`, `gen_adv2.py`, `gen_adv3.py`: 171 SDK/config/auth/Tables.Get/bad-session/LZ4
  scenarios not in `gen_sdk.py` (env value parsing, 21 profile files x 2, `~/.databrickscfg`
  DEFAULT profiles, metadata-service/GitHub/ADO/Azure/MSI error bodies, 22 table names,
  Invalid SessionHandle on other RPCs, empty error bodies). `export_adv.py` wrote the
  `tests/fixtures/sdk_adv_*` fixtures (config files in `tests/sdkfiles/adv/`).
- `gen_vals.py` + `valprobe_main.go.txt` (Go: `strconv.FormatFloat`, sql-go `jsonfmt`
  `appendFloat` and `decimalfmt`, arrow-go `decimal128.ToFloat64`, `parseInLocation`,
  `time.Format`) vs `rsval_main.rs.txt` (`govalue`): 147,438 values, `cmpvals.py` compares.
