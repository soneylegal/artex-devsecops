#!/usr/bin/env python3
"""Set panel agent skill visibility defaults for the browser-enabled worker.

Worker (4) and Penetration Testing (6) agents get playwright-cli enabled and
api-recon disabled (api-recon's runtime requires puppeteer-core + /usr/bin/chromium,
which are not part of the hardened worker image; playwright-cli is validated).
"""
import argparse
import json
import subprocess
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description="Configure ARTEX panel agent_skill_visibility defaults")
    parser.add_argument("--container", default="artex-panel-postgres-1")
    parser.add_argument("--user", default="artex")
    parser.add_argument("--database", default="artex")
    args = parser.parse_args(argv)
    sql = (
        "BEGIN; "
        "DELETE FROM agent_skill_visibility WHERE agent_id IN (4, 6) AND skill_name = 'api-recon'; "
        "INSERT INTO agent_skill_visibility (agent_id, skill_name, enabled) VALUES "
        "(4, 'playwright-cli', true), (6, 'playwright-cli', true) "
        "ON CONFLICT (agent_id, skill_name) DO UPDATE SET enabled = true; "
        "COMMIT;"
    )
    proc = subprocess.run(
        ["docker", "exec", args.container, "psql", "-U", args.user, "-d", args.database, "-v", "ON_ERROR_STOP=1", "-c", sql],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        print(f"error: psql failed: {proc.stderr.strip()[:500]}", file=sys.stderr)
        return 1
    check = subprocess.run(
        ["docker", "exec", args.container, "psql", "-U", args.user, "-d", args.database, "-Atc",
         "SELECT agent_id, skill_name, enabled FROM agent_skill_visibility WHERE agent_id IN (4,6) ORDER BY agent_id, skill_name"],
        capture_output=True, text=True, check=False,
    )
    print(json.dumps({"updated": True, "rows": [line for line in check.stdout.splitlines() if line.strip()]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
