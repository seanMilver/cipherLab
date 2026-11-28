# DSL Specification

_Syntax and semantics of the cryptoDSL language: lexical structure, grammar, types and built-in operations._

The authoritative grammar is [`src/cryptodsl/frontend/grammar.lark`](../src/cryptodsl/frontend/grammar.lark).
It is parsed by Lark's LALR(1) parser, and the test suite builds it in Lark's strict mode so any
grammar conflict fails the build.

## Pipeline

```
source --Lark LALR(1)--> parse tree --Transformer--> AST --checker--> checked AST (+ type table) --> runtime
```

| Stage   | Module                       | Rejects                                                   |
|---------|------------------------------|-----------------------------------------------------------|
| Parse   | `frontend/parser.py`         | malformed syntax (`ParseError`)                           |
| Check   | `compiler/checker.py`        | unknown names, type mismatches, bad assignments (`CompileError`) |
| Run     | `runtime/runtime.py`         | wrong input sizes, division by zero, unknown primitives (`ExecutionError`) |

The checker records the semantic type of every expression in a table; the runtime (and a future IR
lowering) reads types from that table instead of recomputing them.

## Program structure

One algorithm per file. Declarations come first, then statements; the algorithm ends with `return`.

```
algorithm Name {
  kind = "hash"                    # required, once
  parameter_set = "SHA3-256"       # required, once

  type Word = [32]                 # type aliases
  input message: Bytes             # one or more inputs (read-only)
  output digest: Bytes             # exactly one output

  fn helper(x: Word) -> Word {     # functions
    return x <<< 3
  }

  let d = sha3_256(message)        # statements
  return d                         # must be last
}
```

Comments start with `#` or `//`. Statements need no separator.

## Types

| Written            | Meaning                                    | Run-time value |
|--------------------|--------------------------------------------|----------------|
| `Bit`              | a single bit (result of comparisons)       | `bool`         |
| `[n]`              | an n-bit word, e.g. `[32]`                 | `Word`         |
| `[k]T`             | k values of type T, e.g. `[16][8]`, `[4]Word` | `tuple`     |
| `Bytes`            | a byte string of any length                | `bytes`        |
| `Integer`          | an unbounded integer (literals, loop counters) | `int`      |
| `u8` … `u128`      | aliases for `[8]` … `[128]`                |                |

Words are big-endian: bit 0 of a word is its most significant bit, and when a value is turned into
bytes the most significant byte comes first (as in Cryptol).

Inputs and outputs must be `Bytes` or a fixed-size type that is a whole number of bytes. A `[16][8]`
input must be given exactly 16 bytes; a `[32]` input, 4 bytes.

### Implicit conversions

Only two, and only where a value is stored or passed (`let x: T = …`, assignment, function argument,
`return`):

* an `Integer` becomes a word of the required width (`let w: [8] = 7`); a literal that does not fit is
  a compile error;
* `Bytes` ↔ `[n][8]` (the length is checked at run time).

Operators never convert between different types: `[32] ^ [16]` is a compile error.

## Literals

| Literal          | Type                                      |
|------------------|-------------------------------------------|
| `0xff`, `0x0001` | `[4 × digits]`: `[8]`, `[16]`             |
| `0b101`          | `[digits]`: `[3]`                         |
| `42`             | `Integer`, or the width the context needs |
| `h"deadbeef"`    | `[4][8]` (even number of hex digits)      |
| `[a, b, c]`      | `[3]T`, all elements the same type        |

## Operators

From lowest to highest precedence; all binary operators are left-associative, comparisons do not chain.

| Operators                       | Operands                                   | Result     |
|---------------------------------|--------------------------------------------|------------|
| `==` `!=`                       | same type                                  | `Bit`      |
| `<` `<=` `>` `>=`               | same numeric type (unsigned)               | `Bit`      |
| `\|`                            | same type: `Bit`, word, or sequences of those (element-wise) | same |
| `^`                             | as `\|`                                    | same       |
| `&`                             | as `\|`                                    | same       |
| `++`                            | sequences with the same element type; `Bytes ++ [n][8]` gives `Bytes` | `[a+b]T` |
| `<<` `>>` `<<<` `>>>`           | word on the left, number on the right     | the word   |
| `+` `-`                         | same numeric type; words wrap modulo 2ⁿ   | same       |
| `*` `/` `%`                     | as `+`                                     | same       |
| `~x` `-x`                       | bitwise type / numeric type                | same       |
| `f(…)` `x[i]` `x[a .. b]`       | call, index, slice (end exclusive, constant bounds) |   |

Comparisons bind loosest, so `x & 1 == 0` means `(x & 1) == 0`.

## Statements

| Statement                         | Rules                                                          |
|-----------------------------------|----------------------------------------------------------------|
| `let x = e` / `let x: T = e`      | declares a variable; no redeclaring a visible name             |
| `x = e`, `s[i] = e`, `m[i][j] = e`| target must be a `let` variable or a function parameter        |
| `for i in a .. b { … }`           | `a`, `b` constant; `b` exclusive; `i` is a read-only `Integer` |
| `if cond { … } else { … }`        | `cond` must be a `Bit`                                         |
| `return e`                        | only as the last statement of an algorithm or function        |

Blocks (`{ … }`) open a new scope: names declared inside are not visible after the block.

## Functions

```
fn name(p1: T1, p2: T2) -> R { statements; return e }
```

A function sees only its own parameters (no algorithm variables), can call only functions defined
above it (so no recursion), and must end with `return`.

## Built-in functions

| Function   | Type                                   | Notes                                              |
|------------|----------------------------------------|----------------------------------------------------|
| `join(x)`  | `[k][m]T -> [k*m]T`                    | e.g. `[4][8] -> [32]`                              |
| `split(x)` | `[k*m]T -> [k][m]T`                    | result type comes from context: `let w: [4][32] = split(x)`; also accepts `Bytes` (length checked at run time) |

## Primitives

Any other call (e.g. `sha3_256(m)`) is a cryptographic primitive supplied by the runtime registry
(`DEFAULT_PRIMITIVES`, or the `primitives` argument of `execute`). Arguments must be `Bytes` or
`[n][8]`; the result is `Bytes`. Built in: `sha3_256`.

## Examples

* [`examples/hello_crypto/sha3_digest.cdsl`](../examples/hello_crypto/sha3_digest.cdsl): a primitive call.
* [`examples/chacha20/chacha20_block.cdsl`](../examples/chacha20/chacha20_block.cdsl): the ChaCha20 block
  function written in the DSL, checked against RFC 8439 in `tests/reference/test_chacha20_vectors.py`.
