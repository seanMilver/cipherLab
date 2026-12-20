"""Compiler driver: source text -> parse -> semantic check.

The next stage described in the design, lowering the checked AST to a typed
IR, will plug in here; for now the runtime interprets the checked AST.
"""

from __future__ import annotations

from collections.abc import Iterable

from cipherlab.frontend.parser import parse

from .checker import CheckedAlgorithm, CheckedModule, CompileError, check

__all__ = ["CheckedAlgorithm", "CheckedModule", "CompileError", "compile_source"]


def compile_source(source: str, primitives: Iterable[str] = ()) -> CheckedModule:
    """Parse and semantically check one cipherLab source file.

    Raises :class:`~cipherlab.frontend.parser.ParseError` for syntax errors and
    :class:`CompileError` for programs that parse but break the language rules.

    The standard primitives (such as ``sha3_256``) are always available.
    ``primitives`` names any custom ones the program calls, so crypto adapters
    can be added without changing the compiler; the dictionary that is later
    given to ``execute`` can be passed here as it is.
    """
    return check(parse(source), primitives)
