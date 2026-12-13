"""`manage.py tenable_instance_metadata_check`: what the grid holds for 90191 and 90427, safe to paste into an issue.

    manage.py tenable_instance_metadata_check --as <username> [--instance <instance name>]
    manage.py tenable_instance_metadata_check --as <username> --plugin <id> ... --family <name> ...

Runs as the named user, who must hold ``grid.read``; reads only, writes nothing; prints Markdown with every value
replaced by a placeholder (req-tenable-instance-metadata-check). See ``tap_plugin.tenable.instance_metadata_check``.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from typing import Any

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError, CommandParser

from tap_auth.actors import acting_as


def _package_version() -> str:
    try:
        return version("tenable-tap")
    except PackageNotFoundError:
        return "unknown"


class Command(BaseCommand):
    help = "Report the shape of stored 90191/90427 output with no values, for a GitHub issue (req-tenable-instance-metadata-check)."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--as", dest="operator", required=True, help="Username to read as; must hold grid.read.")
        parser.add_argument("--instance", default=None, help="Report one Security Center, by its instance name; it is not printed.")
        parser.add_argument("--plugin", action="append", default=[], help="Report the stored output shapes of this plugin id instead (repeatable).")
        parser.add_argument("--family", action="append", default=[], help="Report the stored output shapes of every plugin in this family instead (repeatable).")

    def handle(self, *args: Any, **options: Any) -> None:
        from tap_auth.errors import AuthzError
        from tap_auth.policy import authorize
        from tap_grid.caller_context import get_caller_context

        from tap_plugin.tenable import instance_metadata_check as check

        bad = [p for p in options["plugin"] if not p.isdigit()]
        if bad:
            raise CommandError(f"--plugin takes Tenable plugin ids, which are digits; {len(bad)} value(s) are not")
        try:
            operator = get_user_model().objects.get(username=options["operator"])
        except get_user_model().DoesNotExist as exc:
            raise CommandError(f"no user {options['operator']!r}") from exc
        try:
            with acting_as(operator):
                authorize(get_caller_context(), "grid.read", operation="tenable.instance_metadata_check")
                if options["plugin"] or options["family"]:
                    plugins, seen = check.gather_plugins(options["plugin"], options["family"], options["instance"])
                else:
                    consoles, seen = check.gather(options["instance"])
        except AuthzError as exc:
            raise CommandError(f"refused: {exc}") from exc
        try:
            if options["plugin"] or options["family"]:
                asked = "; ".join(filter(None, (
                    f"plugins {', '.join(options['plugin'])}" if options["plugin"] else "",
                    # Family names are not printed, not even the operator's own (AI review on #79, Codex).
                    f"{len(options['family'])} famil{'y' if len(options['family']) == 1 else 'ies'} by name, not printed" if options["family"] else "",
                )))
                text = check.plugin_report(plugins, seen, asked, _package_version())
            else:
                text = check.report(consoles, seen, _package_version())
        except check.Leak as exc:
            raise CommandError(f"refused: {exc}") from exc
        self.stdout.write(text, ending="")
