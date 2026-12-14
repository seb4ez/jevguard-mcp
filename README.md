# JevGuard MCP Server

Zero-dependency Model Context Protocol (MCP 2024-11-05) stdio server for deterministic decision caching, probability calibration, and safe routing across **TypeSafe AI (`jev-latest`)**, **Google Gemini Decisions (`gemini-decision-1`)**, and **SubQ Snap (`subq-snap-1.3`)**.

Built purely on the Python standard library — no `npm`, `npx`, or external `pip` packages required.

---

## Supported Providers

| Provider | Default Model | Auth Environment Variable | Wire Format |
| :--- | :--- | :--- | :--- |
| `typesafe` | `jev-latest` | `TYPESAFE_API_KEY` | `Authorization: Bearer`, `"state"` |
| `gemini` | `gemini-decision-1` | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | `x-goog-api-key`, `"input"` |
| `subq` | `subq-snap-1.3` | `SUBQ_API_KEY` | `Authorization: Bearer`, `"state"` |

Set `JEVGUARD_PROVIDER` (or pass `"provider"` / `"model"` in tool arguments) to switch backends without changing your MCP client setup.

---

## Installation

```bash
pip install jevguard-mcp
```

Run over stdio:

```bash
jevguard-mcp
# or
python -m jevguard_mcp
```

---

## MCP Client Configuration

Example for Claude Desktop (`claude_desktop_config.json`) or Cursor using Gemini Decisions:

```json
{
  "mcpServers": {
    "jevguard": {
      "command": "python",
      "args": ["-m", "jevguard_mcp"],
      "env": {
        "JEVGUARD_PROVIDER": "gemini",
        "GEMINI_API_KEY": "your-key-here"
      }
    }
  }
}
```

Swap `JEVGUARD_PROVIDER` to `"subq"` (with `SUBQ_API_KEY`) or `"typesafe"` (with `TYPESAFE_API_KEY`) as needed.

---

## Exposed Tools

* **`evaluate_decision`** (`jevguard_evaluate_decision`) — Prunes state, injects `UNRESOLVED_OR_OTHER` escapes on open-world choices, checks local SHA-256 cache, dispatches to the selected Decision API, and calibrates probabilities.
* **`evaluate_command_safety`** (`jevguard_evaluate_command_safety`) — Evaluates shell commands before execution and fails closed to `MANUAL_REVIEW_REQUIRED` on ambiguity or low confidence.
* **`verify_code_patch`** (`jevguard_verify_code_patch`) — Reviews unified diffs for regressions, missing edge cases, or unintended edits.
* **`prune_state`** (`jevguard_prune_state`) — Strips `null`s, empty containers, and redundant whitespace while protecting cyclic references.
* **`calibrate_probabilities`** (`jevguard_calibrate_probabilities`) — Local offline certainty & dispersion check (`AMBIGUOUS_STATE` vs `CONFIDENT`).
* **`cache_fingerprint`** (`jevguard_cache_fingerprint`) — Computes canonical SHA-256 fingerprints with volatile key masking (`trace_id`, `timestamp`, `request_id`, etc.).
* **`cache_stats`** (`jevguard_cache_stats`) — Reports cache hits, misses, and estimated tokens saved.

---

## Running Offline Tests

```bash
python -m unittest discover -v
```

## License

MIT
