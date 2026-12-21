# DSL Specification

_Syntax and semantics of the cipherLab language: lexical structure, grammar, types and built-in operations._

The authoritative grammar is [`src/cipherlab/frontend/grammar.lark`](../src/cipherlab/frontend/grammar.lark).
It is parsed by Lark's LALR(1) parser, and the test suite builds it in Lark's strict mode so any
grammar conflict fails the build.

## Pipeline

```
source --Lark LALR(1)--> parse tree --Transformer--> AST --checker--> checked AST (+ type table) --pygen--> Python functions --> runtime
```

| Stage   | Module                       | Rejects                                                   |
|---------|------------------------------|-----------------------------------------------------------|
| Parse   | `frontend/parser.py`         | malformed syntax (`ParseError`)                           |
| Check   | `compiler/checker.py`        | unknown names, type mismatches, bad assignments (`CompileError`) |
| Translate | `compiler/pygen.py`        | nothing: every checked program can be translated |
| Run     | `runtime/runtime.py`         | wrong input sizes, division by zero, missing custom primitives (`ExecutionError`) |

The checker records the semantic type of every expression in a table; later stages read types from
that table instead of recomputing them.

### Two engines

`execute(module, inputs, engine=...)` can run a program in two ways, with the same results and errors:

* `"python"` (default) translates the module to Python functions once and runs those. Words become
  plain integers and sequences become lists. A mask or an index check is left out only when the range
  of the value shows that it is not needed, and a list is copied only when two names could share it.
  `compiled(module).source` in `runtime/compiled.py` is the generated code.
* `"interpreter"` walks the checked AST. It is about 150 times slower on ML-KEM-768, but follows the
  rules below one by one, so the tests compare the translation with it.

## Program structure

A file is a *module*: constants, type aliases and functions shared by one or more algorithms
(for example ML-KEM's `KeyGen`, `Encaps` and `Decaps`). Each item can only use what is defined
above it.

```
const Q = 3329                     # module constants
const N = 256
type Poly = [N][16]                # a constant can size a type

fn g(seed: [32][8]) -> ([32][8], [32][8]) {   # a function can return several values
  let h = sha3_512(seed)
  return h[0 .. 32], h[32 .. 64]
}

algorithm KeyGen {
  kind = "kem"                     # required, once
  parameter_set = "ML-KEM-768"     # required, once

  type Word = [32]                 # algorithm-local type aliases and functions
  input d: [32][8]                 # one or more inputs (read-only)
  output ek: [32][8]               # one or more outputs
  output dk: [32][8]

  let (rho, sigma) = g(d)          # unpack several values
  return rho, sigma                # one value per output, must be last
}
```

Inside an algorithm, declarations (`kind`, `parameter_set`, `type`, `input`, `output`, `fn`) come
first, then statements. Comments start with `#` or `//`. Statements need no separator.

When a file has several algorithms, choose one with `execute(module, inputs, algorithm="KeyGen")` or
`cipherlab run file.cdsl --algorithm KeyGen`.

## Constants

`const NAME = expr` or `const NAME: T = expr` at module level. Constants are read-only and visible to
every function and algorithm defined after them. An integer constant whose value is known at compile
time can be used as a sequence size (`[N][16]`), a loop bound and a slice bound. A constant can also be a
table: `const ZETAS: [128][16] = [1, 1729, …]`.

## Types

| Written            | Meaning                                    | Value in the interpreter |
|--------------------|--------------------------------------------|----------------|
| `Bit`              | a single bit (result of comparisons)       | `bool`         |
| `[n]`              | an n-bit word, e.g. `[32]`                 | `Word`         |
| `[k]T`             | k values of type T, e.g. `[16][8]`, `[4]Word` | `tuple`     |
| `Bytes`            | a byte string of any length                | `bytes`        |
| `Integer`          | an unbounded integer (literals, loop counters) | `int`      |
| `(T1, T2, …)`      | several values; only as a function's return type | `tuple`  |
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
| `x[s +: n]`                     | `n` elements starting at `s`; `s` may vary, `n` is constant | `[n]T` |

Comparisons bind loosest, so `x & 1 == 0` means `(x & 1) == 0`.

## Statements

| Statement                         | Rules                                                          |
|-----------------------------------|----------------------------------------------------------------|
| `let x = e` / `let x: T = e`      | declares a variable; no redeclaring a visible name             |
| `let (a, b) = f(…)`               | unpacks a function's several return values                     |
| `x = e`, `s[i] = e`, `m[i][j] = e`| target must be a `let` variable or a function parameter        |
| `for i in a .. b { … }`           | `a`, `b` constant; `b` exclusive; `i` is a read-only `Integer` |
| `while cond { … }`                | `cond` must be a `Bit`; for loops whose length depends on the data, such as rejection sampling. Nothing stops a loop whose condition never becomes false. |
| `if cond { … } else { … }`        | `cond` must be a `Bit`                                         |
| `return e` / `return e1, e2`      | only as the last statement of an algorithm or function; one value per output |

Blocks (`{ … }`) open a new scope: names declared inside are not visible after the block.

## Functions

```
fn name(p1: T1, p2: T2) -> R { statements; return e }
```

```
fn name(p1: T1, p2: T2) -> (R1, R2) { statements; return e1, e2 }
```

A function sees its own parameters and module constants (no algorithm inputs or variables), can call
only functions defined above it (so no recursion), and must end with `return`. Module-level
functions are shared by all algorithms; functions declared inside an algorithm are visible only there.

## Built-in functions

Words and byte strings are big-endian; the `_le` variants put element 0 in the *least* significant
position, as FIPS 203/204 do when packing bits and bytes.

| Function      | Type                     | Notes                                              |
|---------------|--------------------------|----------------------------------------------------|
| `join(x)`     | `[k][m]T -> [k*m]T`      | element 0 most significant, e.g. `[4][8] -> [32]`  |
| `split(x)`    | `[k*m]T -> [k][m]T`      | inverse of `join`; result type from context: `let w: [4][32] = split(x)`; also accepts `Bytes` (length checked at run time) |
| `join_le(x)`  | `[k][m]T -> [k*m]T`      | element 0 least significant: `join_le(h"11223344") == 0x44332211` |
| `split_le(x)` | `[k*m]T -> [k][m]T`      | inverse of `join_le`; result type from context     |
| `reverse(x)`  | `[k]T -> [k]T`           | reverses the elements (on a word: its bits)        |
| `zero()`      | `T`                      | all-zero value of the type the context declares: `let p: [256][16] = zero()` |

For example, FIPS 203's ByteEncode₁₂ of `parts: [256][12]` is `split_le(join_le(parts))`.

## Primitives

Cryptographic primitives are called like functions but implemented in Python. The four below are always
available. A custom primitive is named when compiling and supplied when running:

```python
primitives = {"my_hash": lambda data: ...}             # bytes in, bytes out
module = compile_source(source, primitives)
execute(module, inputs, primitives)
```

Calling any other undefined name is a compile error (`Unknown function 'sha3_265'; did you mean 'sha3_256'?`).

| Primitive          | Arguments                  | Result                                             |
|--------------------|----------------------------|----------------------------------------------------|
| `sha3_256(m)`      | `Bytes` or `[n][8]`        | `[32][8]`                                          |
| `sha3_512(m)`      | `Bytes` or `[n][8]`        | `[64][8]`                                          |
| `shake128(m, len)` | bytes, output length       | `[len][8]` if `len` is a constant, else `Bytes`    |
| `shake256(m, len)` | bytes, output length       | as `shake128`                                      |
| a custom primitive | bytes or numbers           | `Bytes`                                            |

Because SHAKE output is a stream, asking for more bytes later returns the same prefix, so a
rejection-sampling loop can request a longer output when it runs short.

## Examples

* [`examples/hello_crypto/sha3_digest.cdsl`](../examples/hello_crypto/sha3_digest.cdsl): a primitive call.
* [`examples/chacha20/chacha20_block.cdsl`](../examples/chacha20/chacha20_block.cdsl): the ChaCha20 block
  function written in the DSL, checked against RFC 8439 in `tests/reference/test_chacha20_vectors.py`.
* [`examples/ml_kem/ml_kem_768.cdsl`](../examples/ml_kem/ml_kem_768.cdsl): ML-KEM-768 (FIPS 203), checked against the
  NIST ACVP vectors in `tests/reference/test_ml_kem_768_vectors.py`.
* `tests/unit/test_language_features.py`: FIPS 203 ByteEncode₁₂/ByteDecode₁₂ and SampleNTT parsing written
  in the DSL and checked against the FIPS 203 pseudocode.
