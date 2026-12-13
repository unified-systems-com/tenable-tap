"""`manage.py tenable_instance_metadata_check`: what the grid holds for 90191 and 90427, safe to paste into an issue.

    manage.py tenable_instance_metadata_check --as <username> [--instance <instance name>]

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

    def handle(self, *args: Any, **options: Any) -> None:
        from tap_auth.errors import AuthzError
        from tap_auth.policy import authorize
        from tap_grid.caller_context import get_caller_context

        from tap_plugin.tenable import instance_metadata_check as check

        try:
            operator = get_user_model().objects.get(username=options["operator"])
        except get_user_model().DoesNotExist as exc:
            raise CommandError(f"no user {options['operator']!r}") from exc
        try:
            with acting_as(operator):
                authorize(get_caller_context(), "grid.read", operation="tenable.instance_metadata_check")
                consoles, seen = check.gather(options["instance"])
        except AuthzError as exc:
            raise CommandError(f"refused: {exc}") from exc
        try:
            text = check.report(consoles, seen, _package_version())
        except check.Leak as exc:
            raise CommandError(f"refused: {exc}") from exc
        self.stdout.write(text, ending="")
