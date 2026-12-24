# Using CipherLab

_What each screen is for, in the order you normally use them. Start the GUI with
`cipherlab gui` in the repository folder; stop it with Ctrl+C in that terminal._

## The work, step by step

| Step | Screen | What you do there |
|---|---|---|
| 1 | **Spec editor** | write or open a spec, fix the errors the compiler shows, run one algorithm on your own inputs, save a version |
| 2 | **Reference tests** | run the official NIST test vectors against an implementation and see which cases match |
| 3 | **Network experiment** | run the full key exchange between a client and a server, under network conditions you choose |
| 4 | **Results** | read and compare the saved experiments: a **deep dive** into one or a few, or an **overview** of all of them |

New to the language? Read **Writing specs: a guide** (on the left): it goes from a first spec to
turning a standard's pseudocode into cipherLab, with the common errors and what to do about them.
The **Language reference** is the exact definition of every rule.

## 1 · Spec editor

* **Spec files** (left): every `.cdsl` file in `examples/` and `specs/`. **New spec** starts one in
  `specs/` from a template that already compiles.
* **Algorithm blocks** (left): click one to jump to it. The constants are listed below.
* **Editor** (middle): the spec is checked about half a second after you stop typing. Errors are
  underlined, and the problems panel says what is wrong and where; click it to jump to the line.
* **Quick run** (right): choose an algorithm block, fill in its inputs as hex (each shows the bytes it
  needs), and press **Run**. **Random inputs** fills them in; **Use earlier outputs** takes the outputs
  of an earlier run with the same name, so you can run KeyGen → Encaps → Decaps by hand. A run is
  stopped after 30 seconds, so an endless loop cannot freeze the GUI.
* **Save version**: only when the spec compiles. The file is written, and a numbered copy with its
  SHA-256 fingerprint is kept in `spec_versions/`. Reports name the build (`build-…`) they tested.

## 2 · Reference tests

Choose the implementation, the operations and how many cases per group, then **Run tests**.

* **Match**: every output equal to NIST's, byte for byte.
* **Behaviour passed**: a case built from bad input (for example a modified ciphertext); the
  implementation behaved as the standard requires.
* **Failed**: a different output, an error, or a rejected input. Click the row: for public outputs
  you see the bytes around the first difference, for secret outputs only its position.
* **Not tested**: counted openly; the implementation does not provide what the case needs.

Click a count at the top to show only those cases. Full runs are saved in `benchmark_results/`.

## 3 · Network experiment

* The diagram shows who runs which operation and the messages that cross the network, with sizes
  read from the spec.
* **Where**: Docker (two containers, with network conditions; start Docker Desktop first) or this
  computer (no network conditions).
* **Network profile** and the sliders: delay is the round trip; it, jitter, loss and bandwidth are
  applied to each direction. The profiles are example settings, not measurements of real networks.
* **Trials**: 30 is the minimum for reliable numbers; fewer is fine for trying things out.
* **Also run the baseline** runs "no impairment" in the same run, for comparison.

One experiment runs at a time. When it finishes, **Open the result** shows it on screen 4.

## 4 · Results

Two views, chosen at the top of the screen.

### Deep dive: one experiment or a few

Choose experiments with **+ Add**. The first one is the **reference**: changes are measured from
it (click another's ★ to make it the reference). Then choose the **measure** the charts show: the
full exchange, the network part, or one operation.

* **Numbers**: the summary of each experiment side by side, with the change from the reference.
* **Distribution**: every trial as a dot, with the middle half (box) and the median (line). Wide
  boxes and far dots mean the measure varies a lot between trials.
* **Cumulative**: how many exchanges had finished by each time. A curve further left is faster; a
  long flat tail on the right means a few slow exchanges.
* **Trial by trial**: the measure in the order the trials ran. Look for drift, or single slow trials.
* **Where the time goes**: each experiment's medians split into KeyGen, Encaps, Decaps and the
  network, in milliseconds or as a share of the whole.
* **Trials**: the raw numbers of every trial, sortable, with the slowest 5% marked.
* **Traceability**: which build, engine, NIST run, network setting and image each experiment used.
  Rows where the experiments differ are marked: those are the differences that can explain the
  numbers.

**Export CSV** saves the numbers; **Export JSON** saves the original report with every trial.

### Overview: all experiments

Filter by implementation and network condition, then look for what stands out:

* **Matrix**: one cell per network condition and implementation, the median full exchange of the
  latest experiment. Empty cells were never run.
* **Full exchange per experiment**: the median (dot) and the range up to the 95th percentile (line),
  grouped by network condition. A long line means unstable times.
* **Computing and network**: how much of each exchange is the three operations and how much is the
  network. This shows when faster cryptography matters, and when the network dominates.
* **Table**: every experiment, sortable. Tick a few and press **Deep dive** to compare them in
  detail; clicking a row or a chart mark opens that experiment.

## Where things are saved

| What | Where |
|---|---|
| NIST runs (screen 2) | `benchmark_results/conformance-<backend>-<time>/report.json` |
| Experiments (screen 3) | `benchmark_results/netem-<backend>-<time>/<condition>.json`, or `experiment-…/report.json` without Docker |
| Spec versions (screen 1) | `spec_versions/<file>/` |

Runs from the command line (`cipherlab netem`, `cipherlab demo`) are saved in the same place and
show up on screen 4 as well. No report contains private keys, shared secrets or randomness.
