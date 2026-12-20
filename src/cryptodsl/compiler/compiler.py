"""Compiler driver: source text -> parse -> semantic check.

The next stage described in the design, lowering the checked AST to a typed
IR, will plug in here; for now the runtime interprets the checked AST.
"""

from __future__ import annotations

from cryptodsl.frontend.parser import parse

from .checker import CheckedAlgorithm, CheckedModule, CompileError, check

__all__ = ["CheckedAlgorithm", "CheckedModule", "CompileError", "compile_source"]


def compile_source(source: str) -> CheckedModule:
    """Parse and semantically check one CryptoDSL source file.

    Raises :class:`~cryptodsl.frontend.parser.ParseError` for syntax errors and
    :class:`CompileError` for programs that parse but break the language rules.
    Primitive names (such as ``sha3_256``) are resolved later by the runtime
    registry, so crypto adapters can be added without changing the compiler.
    """
    return check(parse(source))
