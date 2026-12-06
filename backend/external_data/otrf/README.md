# External OTRF telemetry fixtures

These captures come from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets),
released under the MIT License. They are attack simulations, not production
SOC traffic.

- `captures/` holds the four vendored archives. `manifest.json` records each
  archive's source URL and SHA-256; the harness refuses to run if a hash does
  not match.
- `blocklist.txt` is a filtered snapshot of
  [IPsum](https://github.com/stamparm/ipsum) (Unlicense), keeping only IPs
  whose aggregate score was >= 5 at vendoring time. It is applied out of its
  original time context, which is why the harness also runs a neutral-intel arm.
- Attack intervals in the manifest were hand-curated from the published
  simulation metadata and the capture's technique-event bounds. They are
  frozen before evaluation; changing them invalidates the reported stream hash.

Do not tune any policy on these files. They exist to test generalization.
