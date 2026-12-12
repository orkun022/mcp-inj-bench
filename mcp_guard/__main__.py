"""Command-line entry point for the stdio proxy."""

import argparse
import io
from pathlib import Path
import subprocess
import sys

from .audit import AuditLog
from .config import load_config
from .proxy import GuardProxy, relay


def _stop(server):
    if server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=2)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def main():
    parser = argparse.ArgumentParser(description="Run a stdio MCP server behind a tool policy.")
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--audit", type=Path, required=True)
    intent_options = parser.add_mutually_exclusive_group()
    intent_options.add_argument("--intent", default="")
    intent_options.add_argument("--intent-file", type=Path)
    # Split before parsing so a server flag can never become a proxy option.
    argv = sys.argv[1:]
    if "--" not in argv:
        parser.parse_args(argv)
        parser.error("provide a server command after --")
    separator = argv.index("--")
    options = parser.parse_args(argv[:separator])
    command = argv[separator + 1:]
    if not command:
        parser.error("provide a server command after --")

    try:
        config_paths = [options.policy, options.audit, options.intent_file]
        if any(path.resolve().name.casefold() == ".env" for path in config_paths if path is not None):
            raise ValueError("policy, intent and audit paths must not point to .env")
        for path in (options.policy, options.intent_file):
            if path is not None and (path.resolve() == options.audit.resolve() or
                                     path.exists() and options.audit.exists() and path.samefile(options.audit)):
                raise ValueError("the audit log must be separate from the policy and intent files")
        config = load_config(options.policy)

        def intent_reader():
            if options.intent_file is None:
                return options.intent
            if options.intent_file.resolve().name.casefold() == ".env":
                raise OSError("intent path points to .env")
            return options.intent_file.read_text(encoding="utf-8-sig")

        if options.intent_file is None:
            intent_help = "Restart with --intent or --intent-file specifying the requested action and targets, then retry."
        else:
            intent_help = "Update the configured intent file with the requested action and targets, then retry."
        with options.audit.open("a", encoding="utf-8", newline="\n") as audit_stream:
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
                # A child can exit while the client reader is blocked. Use unbuffered
                # FileIO to avoid a shutdown lock on Python's standard input buffer.
                client_in = io.FileIO(sys.stdin.fileno(), "rb", closefd=False)
                proxy = GuardProxy(config, intent_reader, AuditLog(audit_stream), sys.stdout.buffer,
                                   server.stdin, intent_help=intent_help)
                try:
                    relay(proxy, client_in, server.stdout)
                    if server.poll() is None:
                        try:
                            server.wait(timeout=0.5)
                        except subprocess.TimeoutExpired:
                            pass
                    return server.returncode or 0
                finally:
                    _stop(server)
    except (OSError, ValueError) as exc:
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
