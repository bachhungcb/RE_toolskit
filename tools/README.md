# tools/

Mounted read-only into the `toolworker` container at `/tools`.

- `tools.yml`: which tools run on which artifact files, their command lines, and the alert rules applied to their CSV/JSON output. Read again at the start of every job.
- `fetch-ez.sh`: downloads Eric Zimmerman's tools here (`bash tools/fetch-ez.sh [Tool ...]`).
- `<Tool>/`: the tool binaries (`EvtxECmd/EvtxECmd.dll`, ...). Not versioned in git.

Rules for a tool entry are documented at the top of `worker/toolrunner/config.py`.
