# Writing specs in cipherLab

_A guide for new users: how to turn the pseudocode of a standard (FIPS 203, RFC 8439, ...) into a
cipherLab spec that compiles, runs, and can be tested._

The exact rules of the language are in [dsl-spec.md](dsl-spec.md). This guide explains them in the
order you need them, with examples and the mistakes people make first. Every example below is
compiled by the test suite (`tests/unit/test_writing_specs_guide.py`), and the ones marked
`# try:` are also run, so they all work as shown.

## 1. Before you start

A **spec** is a text file ending in `.cdsl` that describes an algorithm step by step, much like the
pseudocode in a standard, but precise enough for a computer to run. CipherLab:

1. **checks** it (are the names known, do the sizes fit?) and tells you the line of any mistake;
2. **runs** it on inputs you give it;
3. **tests** it against official answers (NIST vectors) and runs it in a client-server experiment.

Where to write it:

* **In the GUI** (`cipherlab gui`, screen 1 · Spec editor): press **New spec**, type, and watch the
  problems panel. **Quick run** runs one algorithm on hex inputs. This is the easiest way to start.
* **In any editor**, then run it from the terminal:
  `cipherlab run myspec.cdsl --input-hex message=616263`.

## 2. Your first spec

```cdsl
# My first spec: the SHA3-256 hash of a message.
algorithm Hash {
  kind = "hash"
  parameter_set = "SHA3-256"

  input message: Bytes
  output digest: [32][8]

  return sha3_256(message)
}
# try: Hash message=616263 -> digest=3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532
```

Line by line:

* `#` starts a comment (so does `//`). Use comments generously: write the standard's step numbers.
* `algorithm Hash { ... }` is one algorithm. A file can hold several (section 12).
* `kind` and `parameter_set` are required labels. They are free text: describe what this is.
* `input message: Bytes`: an input called `message`, a byte string of any length.
* `output digest: [32][8]`: an output of 32 bytes (32 values of 8 bits each).
* `return ...`: the value of each output, in order. It must be the **last** line.

Try it: in Quick run, give `message` the hex `616263` (the text "abc"). The digest starts with
`3a985da7`, the official SHA3-256 test value.

## 3. The shape of a file

```cdsl
const Q = 3329                    # 1. constants, shared by everything below
type Coeff = [32]                 # 2. type names, to make the spec readable

fn add_mod_q(a: Coeff, b: Coeff) -> Coeff {   # 3. functions
  return (a + b) % Q
}

algorithm AddModQ {               # 4. algorithms
  kind = "example"
  parameter_set = "q = 3329"
  input a: Coeff                  # declarations first: kind, parameter_set, input, output
  input b: Coeff
  output sum: Coeff
  return add_mod_q(a, b)          # then the statements
}
# try: AddModQ a=00000d00 b=00000002 -> sum=00000001
```

Two rules about order:

* **Everything can only use what is written above it.** Write helper functions before the functions
  and algorithms that call them. (So a function cannot call itself: there is no recursion.)
* **Inside an algorithm, declarations come before statements**: `kind`, `parameter_set`, `input`,
  `output` (and local `type` and `fn`), then `let`, `for`, `if`, ... and finally `return`.

## 4. Types: the most important part

Every value has a size, and cipherLab checks sizes before running anything. That catches most
mistakes early, but it means you must say what each value is.

| You write | It is | Typical use |
|---|---|---|
| `[8]` | one 8-bit word (a byte) | a byte |
| `[32]` | one 32-bit word | ChaCha20 words, ML-KEM coefficients |
| `[32][8]` | 32 values of `[8]`: 32 bytes | keys, seeds, hashes |
| `[256][32]` | 256 words of 32 bits | a polynomial |
| `[3][256][32]` | 3 polynomials | a vector of polynomials |
| `Bytes` | bytes of any length | messages; values whose length varies |
| `Bit` | one bit | the result of a comparison (`a < b`) |
| `Integer` | a whole number with no size limit | number literals, loop counters, intermediate maths |
| `u8`, `u16`, `u32`, `u64` | the same as `[8]`, `[16]`, `[32]`, `[64]` | |

Read `[k]T` as "k values of type T": `[32][8]` is 32 bytes, `[4][32]` is four 32-bit words. Give
names to the types you use often, as in section 3: `type Poly = [256][32]`.

**Big-endian.** Bit 0 of a word is its *most* significant bit, and when a word becomes bytes the
most significant byte comes first: the `[32]` word `0x11223344` is the bytes `11 22 33 44`. Many
standards are little-endian; section 9 shows the functions for that.

**Inputs and outputs** must be `Bytes` or a whole number of bytes. A `[32][8]` input needs exactly
32 bytes, a `[32]` input exactly 4 bytes (Quick run shows `4 / 4 bytes` as you type).

**Integers become words where a word is needed** (in `let x: [8] = 7`, an assignment, a function
argument or `return`). A number that does not fit is an error, not a silent cut:

```cdsl-error
algorithm TooBig {
  kind = "example"
  parameter_set = "none"
  output o: [8]
  return 300
}
# error: Literal 300 does not fit in [8]
```

Operators never convert between sizes: to combine a `[32]` and a `[16]` you must first make them
the same size.

```cdsl-error
algorithm Mixed {
  kind = "example"
  parameter_set = "none"
  input a: [4][8]
  input b: [2][8]
  output o: [4][8]
  return a ^ b
}
# error: Operands of '^' must have the same type, got [4][8] and [2][8]
```

## 5. Writing values

| Written | Type | Example |
|---|---|---|
| `42` | `Integer` (or the word size the place needs) | `let n: [8] = 42` |
| `0xff`, `0x00ff` | a word of 4 bits per digit: `[8]`, `[16]` | `let mask: [16] = 0x00ff` |
| `0b101` | a word of 1 bit per digit: `[3]` | |
| `h"deadbeef"` | bytes: `[4][8]` | constants from a standard |
| `[1, 2, 3]` | a sequence; all elements the same type | `let s: [3][8] = [1, 2, 3]` |
| `zero()` | all zeros, of the type you declare | `let p: [256][32] = zero()` |

Note that `0xff` is a `[8]`, so it does not fit where a `[16]` is expected: write `0x00ff`.

## 6. Operators, and the one trap

| Operators | Meaning |
|---|---|
| `+ - * / %` | arithmetic (`/` rounds down, `%` is the remainder) |
| `^ & \|` and `~x` | XOR, AND, OR, NOT, bit by bit (also element by element on sequences) |
| `<< >>` and `<<< >>>` | shift and rotate a word |
| `++` | join two sequences (or bytes): `a ++ b` |
| `== != < <= > >=` | compare: the result is a `Bit` |
| `x[i]`, `x[a .. b]`, `x[s +: n]` | one element; elements `a` up to (not including) `b`; `n` elements from `s` |

**The trap: words wrap around.** Arithmetic on a word keeps only its size: on `[8]`, 200 + 100 is
44 (300 − 256), with no warning. This matters for modular arithmetic. In ML-KEM, two coefficients
below 3329 multiply to up to 11 million, which does not fit in 16 bits:

```cdsl
const Q = 3329

algorithm MulModQ {
  kind = "example"
  parameter_set = "q = 3329"
  input a: [32]                   # 32 bits: a * b (up to 3328 * 3328) fits
  input b: [32]
  output product: [32]
  return a * b % Q
}
# try: MulModQ a=00000d00 b=00000d00 -> product=00000001
```

The same with `[16]` words gives `0` instead of `1`, because `a * b` wraps before the `% Q`.
**Rule of thumb: choose a word size that holds the largest intermediate value, not just the result.**
(`Integer` values never wrap, which is why plain numbers like `(3000 + 1000) % 3329` are safe.)

Comparisons bind loosest: `x & 1 == 0` means `(x & 1) == 0`.

## 7. Variables

```cdsl
algorithm Variables {
  kind = "example"
  parameter_set = "none"
  input x: [8]
  output y: [8]

  let a: [8] = 5          # a new variable, with its type
  let b = x ^ a           # the type can be left out when it is clear (here [8])
  b = b + 1               # change a variable
  let t: [4][8] = zero()
  t[2] = b                # change one element
  return t[2]
}
# try: Variables x=01 -> y=05
```

* `let` declares a new name; the same name cannot be declared twice where it is visible.
* **Inputs are read-only.** To change an input, copy it first: `let k = key`.
* A name declared inside `{ ... }` (in a loop or `if`) is not visible after the closing `}`. Declare
  it before the block if you need it afterwards.

## 8. Loops and decisions

```cdsl
algorithm Loops {
  kind = "example"
  parameter_set = "none"
  input data: [4][8]
  output checksum: [8]
  output first_big: [8]

  let sum: [8] = 0
  for i in 0 .. 4 {               # i = 0, 1, 2, 3 (the end is not included)
    sum = sum ^ data[i]
  }

  let found: [8] = 0              # while: when the number of steps depends on the data
  let j: [8] = 0
  while j < 4 {
    if data[j] > 0x7f {
      if found == 0 { found = data[j] }
    }
    j = j + 1
  }
  return sum, found
}
# try: Loops data=01028004 -> checksum=87 first_big=80
```

* **`for i in a .. b`**: `a` and `b` must be known before running (numbers or `const`s), and `b` is
  not included. `i` is an `Integer` you can use as an index or in arithmetic.
* **`while cond`** repeats while `cond` is true. Use it only when the number of steps depends on the
  data (like the rejection sampling in ML-KEM). Make sure the condition becomes false: nothing stops
  an endless loop (Quick run stops it after 30 seconds).
* **`if cond { ... } else { ... }`**: `cond` must be a comparison (a `Bit`).
* **`return` only at the end.** There is no early return: set a variable inside the `if` and return
  it at the end, as `found` above.

```cdsl-error
algorithm EarlyReturn {
  kind = "example"
  parameter_set = "none"
  input x: [8]
  output y: [8]
  if x == 0 { return 1 }
  return x
}
# error: 'return' is only allowed as the last statement
```

## 9. Bits, bytes and words

Standards move between bytes, words and bits all the time. These built-in functions do it:

| Function | What it does | Example |
|---|---|---|
| `join(x)` | sequence → one bigger value, element 0 first (big-endian) | `[4][8]` `11 22 33 44` → `[32]` `0x11223344` |
| `split(x)` | the opposite; say the result type | `let b: [4][8] = split(w)` |
| `join_le(x)` | like `join`, element 0 **last** (little-endian) | `11 22 33 44` → `0x44332211` |
| `split_le(x)` | the opposite of `join_le` | |
| `reverse(x)` | reverse the elements (on a word: its bits) | |
| `zero()` | all zeros of the declared type | |

```cdsl
algorithm LittleEndianWord {
  kind = "example"
  parameter_set = "none"
  input four_bytes: [4][8]
  output word: [32]
  return join_le(four_bytes)      # ChaCha20 and FIPS 203 read words little-endian
}
# try: LittleEndianWord four_bytes=11223344 -> word=44332211
```

Slices take part of a sequence: `x[0 .. 32]` is elements 0 to 31, and `x[s +: 384]` is 384
elements starting at `s` (here `s` may change, for example in a loop: `ek[384 * i +: 384]`).

## 10. Hashes and other primitives

| Call | Result |
|---|---|
| `sha3_256(m)` | 32 bytes |
| `sha3_512(m)` | 64 bytes |
| `shake128(m, n)`, `shake256(m, n)` | `n` bytes (a constant `n` gives `[n][8]`) |

`m` can be `Bytes` or any `[n][8]`; join several parts with `++`: `sha3_512(m ++ sha3_256(ek))`.
A misspelt name is caught: `Unknown function 'sha3_265'; did you mean 'sha3_256'?`.

## 11. From pseudocode to cipherLab

| In the standard | In cipherLab |
|---|---|
| `x ← value` | `let x = value` the first time, `x = value` after |
| `for i from 0 to n − 1` | `for i in 0 .. n` |
| `while condition` | `while condition` |
| `A ‖ B` (concatenation) | `A ++ B` |
| `a ⊕ b` | `a ^ b` |
| `a mod q` | `a % q` (on words big enough, section 6) |
| `⌊a / b⌋` | `a / b` |
| `B[i]`, `B[i : j]` | `B[i]`, `B[i .. j]` (end not included) |
| `H(s)`, `G(s)`, `PRF`, `XOF` | `sha3_256`, `sha3_512`, `shake256`, `shake128` (as the standard says) |
| a sub-algorithm (Algorithm 13, 14, ...) | an `fn` with the same name, above where it is used |
| randomness ("choose a random d") | an `input` (section 12) |

**A worked example: Compress (FIPS 203, section 4.2.1).** The standard defines
Compress_d(x) = ⌈(2^d / q) · x⌋ mod 2^d, rounding to the nearest integer. Without fractions,
rounding to nearest is "add half the divisor, then divide": ((x · 2^d) + ⌊q / 2⌋) / q. For d = 10,
x · 2^10 is at most 3328 · 1024 (about 3.4 million), so 32-bit words are big enough.

```cdsl
const Q = 3329

# FIPS 203, eq. (4.7): Compress_d(x) = round(2^d / q * x) mod 2^d, here d = 10.
fn compress10(x: [32]) -> [32] {
  return ((x << 10) + Q / 2) / Q % 1024
}

algorithm Compress10 {
  kind = "example"
  parameter_set = "ML-KEM, d = 10"
  input x: [32]
  output y: [32]
  return compress10(x)
}
# try: Compress10 x=00000682 -> y=00000200
# try: Compress10 x=00000d00 -> y=00000000
```

The method, which works for any algorithm:

1. Write the standard's constants as `const` and the sizes as `type` names.
2. Write each numbered sub-algorithm as an `fn`, in the standard's order, with a comment giving its
   number. Keep the standard's variable names, so you can compare line by line.
3. For every multiplication, check the largest possible value against the word size (section 6).
4. Test each `fn` on its own as soon as it compiles: wrap it in a small `algorithm` (like
   `Compress10` above) and use Quick run. Finding a wrong byte in a small function is much easier
   than in the whole scheme.
5. Only then write the top-level algorithms (KeyGen, Encaps, ...).

## 12. Several algorithms in one file, and connecting to CipherLab

A scheme such as ML-KEM has several algorithms that share constants and functions. Put them in one
file; each `algorithm` block can be run on its own. This skeleton shows the shape of
`examples/ml_kem/ml_kem_768.cdsl` (with a stand-in for the real maths):

```cdsl
type Seed = [32][8]

fn derive(seed: Seed) -> (Seed, Seed) {        # a function can return several values
  let g = sha3_512(seed)
  return g[0 .. 32], g[32 .. 64]
}

algorithm KeyGen {
  kind = "kem"
  parameter_set = "toy"
  input d: Seed                   # the randomness is an input
  output ek: Seed
  output dk: Seed
  let (rho, sigma) = derive(d)    # unpack several values
  return rho, sigma               # one value per output, in order
}

algorithm Check {
  kind = "kem"
  parameter_set = "toy"
  input ek: Seed
  output hash: [32][8]
  return sha3_256(ek)
}
```

* **Randomness is an input.** Where the standard says "choose a random seed d", declare
  `input d: Seed`. The same inputs then always give the same outputs, which is what lets
  CipherLab compare your spec with NIST's answers (which are given for fixed d, z and m).
* **Names matter for testing.** Screen 2 (Reference tests) and screen 3 (Network experiment) use
  the algorithms named `KeyGen`, `Encaps` and `Decaps` in `examples/ml_kem/ml_kem_768.cdsl`, with
  the inputs and outputs of FIPS 203 (`d, z → ek, dk`; `ek, m → k, c`; `dk, c → k`). Other specs
  can be written, checked and run in the Spec editor; connecting a new algorithm to the reference
  tests is done in the code (`src/cipherlab/algorithms/`).
* Saving a spec in the GUI gives it a new fingerprint (`build-...`), and every report says which
  build was tested.

## 13. Error messages and what to do

The problems panel shows the first error and its line. The stage tells you what kind it is:
**syntax** (the text is not valid cipherLab) or **meaning** (valid text, but names or sizes are wrong).

| Message (start) | What it means | What to do |
|---|---|---|
| `Unexpected '...' at line L, column C; expected ...` | a syntax mistake just before this point | look at the end of the previous line: a missing `}`, `)` or `=` |
| `Unexpected '=' ...; expected ... 'let' ...` on the first statement | an assignment before any `let` | the first statement must be `let`, `for`, `if`, `while` or `return` |
| `Unknown value 'x'` | the name is not declared here | a typo, a variable declared inside an earlier `{ }`, or (inside an `fn`) an algorithm input: pass it as a parameter |
| `Unknown function 'f'` | not defined above this line | move the `fn` above, or fix the name |
| `Operands of '^' must have the same type, got [4][8] and [2][8]` | sizes differ | slice or convert one side |
| `Literal 300 does not fit in [8]` | the number is too big for the word | a bigger word, or a smaller number |
| `The declaration of 'b' expects Bit, got Integer` | a `Bit` comes only from a comparison | write `x == 1` instead of `1` |
| `Cannot assign to input 'w'` | inputs are read-only | copy it: `let v = w` |
| `Duplicate declaration for 'a'` | the name is already declared | use `a = ...` to change it, or another name |
| `Loop bounds must be constant integers` | `for` needs fixed bounds | use a `const`, or a `while` loop |
| `'return' is only allowed as the last statement` | an early return | set a variable, return it at the end |
| `Algorithm 'T' must end with a return statement` | no `return` at the end | add one value per output |
| `The return value expects ([8], [8]), got ...` | wrong number or size of returned values | one value per output, in the order declared |
| `Input 'a' must be 4 bytes for type [4][8], got 1` (when running) | the input has the wrong size | give exactly the declared number of bytes |

## 14. Tips for writing specs efficiently

* **Start from a working file.** Open `examples/ml_kem/ml_kem_768.cdsl` or
  `examples/chacha20/chacha20_block.cdsl` and copy its structure.
* **Small steps.** Write a few lines, let the problems panel check them, then continue. One error at
  a time is easy; twenty at once is not.
* **Test pieces early** with a small wrapper `algorithm` and Quick run (section 11, step 4). Use
  test values from the standard's appendix when it has them.
* **Name things as the standard does**, and put the algorithm and line numbers in comments.
* **Pick word sizes for the biggest intermediate value** (section 6).
* **Use constants for parameters** (`const K = 3`) so a different parameter set is a small change,
  and tables for fixed values (`const ZETAS: [128][32] = [...]`) instead of recomputing them.
* **Prefer `for` over `while`**: fixed loops cannot run forever.
* **Make randomness an input** so every run can be repeated and tested.

## 15. Cheat sheet

```cdsl
const N = 4                              # constant
type Block = [N][8]                      # type name

fn mix(a: Block, b: Block) -> Block {    # function: parameters -> result
  return a ^ b
}

algorithm CheatSheet {
  kind = "example"                       # required
  parameter_set = "cheat sheet"          # required
  input key: Block                       # inputs (read-only) ...
  input message: Bytes
  output tag: [32][8]                    # ... and outputs
  output mixed: Block

  let x = mix(key, h"01020304")          # new variable
  let acc: [8] = 0
  for i in 0 .. N {                      # fixed loop, end not included
    acc = acc + x[i]                     # [8] words wrap around
  }
  if acc == 0 { x[0] = 0xff }            # condition = comparison
  return sha3_256(key ++ message), x     # last line, one value per output
}
```
