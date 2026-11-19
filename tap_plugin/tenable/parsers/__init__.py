"""Parsers that read Tenable plugin output into stored observations (req-tenable-parsers).

Each parser reads the raw text and returns what it found; none edits a stored Tenable field, so a
parser improvement re-parses stored results without re-collecting.
"""
