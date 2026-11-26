# Case studies

## Existing experiments

Build `LEGACY_BIOMETRIC_BENCH` and `LEGACY_PROXIMITY_BENCH` from the repository
root. Use the same EzPC configuration as in the repository README.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target LEGACY_BIOMETRIC_BENCH --parallel
cmake --build build --target LEGACY_PROXIMITY_BENCH --parallel
```

Run the existing Haversine driver in separate terminals, starting `r=2` first.
The example uses `(16,9)` in LUT mode. Use `l=0` for Spline. Both drivers
listen on port 32000 and expect the two processes on the same host.

```bash
build/src/legacy/benchmark/case_studies/LEGACY_PROXIMITY_BENCH r=2 i=16 s=9 l=1
build/src/legacy/benchmark/case_studies/LEGACY_PROXIMITY_BENCH r=3 i=16 s=9 l=1
```

The existing biometric driver uses its built-in `(18,9)` Spline configuration,
which can hit the legacy DCF's 24-bit input limit.

```bash
build/src/legacy/benchmark/case_studies/LEGACY_BIOMETRIC_BENCH r=2
build/src/legacy/benchmark/case_studies/LEGACY_BIOMETRIC_BENCH r=3
```

## dFSS Haversine and biometric evaluation

Configure the case-study directory and build the two drivers.

```bash
cmake -S test/case_studies -B build/case_studies -DCMAKE_BUILD_TYPE=Release
cmake --build build/case_studies --target HAVERSINE_BENCH BIOMETRIC_BENCH --parallel
```

The Haversine driver uses two sine-squared evaluations and two fixed-point
multiplications. Each party computes the cosine of its own latitude locally.
Use `l=1` for LUT, `l=0` for Spline, or `l=2` for the legacy LUT baseline.
Without `t=`, both parties use the
same deterministic public fixtures and A checks the secure output against
the corresponding fixed-point calculation. To use private coordinate files,
pass `t=` on both sides. Each row contains two integer coordinate codes in
`[0, 2^(s-1)]`. A can save the resulting delta codes with `o=`.

```bash
OMP_NUM_THREADS=1 build/case_studies/HAVERSINE_BENCH r=2 p=32200 i=16 s=9 l=1 n=8
OMP_NUM_THREADS=1 build/case_studies/HAVERSINE_BENCH r=3 p=32200 i=16 s=9 l=1 n=8
```

The biometric driver evaluates four `tan(pi*x)` terms and sums them with the
public weights 1, 2, 3, and 4 in the order `x_A, x_B, y_A, y_B`. Each party
supplies its raw integer `x y` features in `[0, 2^s/16]` and A writes the
fixed-point result. Use `method=lut`, `method=spline`, or `method=legacy-lut`
on both sides.

```bash
printf '0 32\n2 2\n' > build/biometric-a.txt
printf '32 0\n2 2\n' > build/biometric-b.txt
OMP_NUM_THREADS=1 build/case_studies/BIOMETRIC_BENCH r=2 p=32400 i=build/biometric-a.txt o=build/biometric-scores.csv b=16 s=9 n=2 method=lut
OMP_NUM_THREADS=1 build/case_studies/BIOMETRIC_BENCH r=3 p=32400 i=build/biometric-b.txt b=16 s=9 n=2 method=lut
```

Both drivers support `(8,5)`, `(16,9)`, and `(18,9)`. Start A before B.
The phase counters separate preprocessing, evaluation, and output to A.
Sum both parties' `direct_bytes_received` and `sci_bytes_sent` to obtain
the total communication per phase.

The legacy LUT modes use the same inputs, outputs, public tables, and weights
as the corresponding dFSS LUT modes. They use the legacy DPF-based public
lookup and, for Haversine, legacy truncation. These modes measure the legacy
primitives on the current workloads. The historical trigonometric drivers
have their own commands above.

Use the archived baseline builds and results for paper comparisons. The current
C++ binaries link the current communication layer for local development.

## Multi-level proximity screening

Build from the repository root with CMake.

```bash
cmake -S test/case_studies -B build/case_studies -DCMAKE_BUILD_TYPE=Release
cmake --build build/case_studies --target PROXIMITY_BENCH --parallel
```

Prepare inputs using the `Data` directory in the extracted dataset.
[GeoLife download](https://www.microsoft.com/en-us/download/details.aspx?id=52367)

```bash
python3 test/case_studies/prepare_proximity.py /path/to/Data build/proximity_data
```

The preprocessor assigns even and odd user IDs to A and B, respectively. It
keeps the earliest observation per side in each five-second time window inside
the Beijing crop and samples from windows with both observations. The default
sample contains 10,000 pairs in a fixed random order. The coordinates in
`a.txt` and `b.txt` are integers in two-meter units in a common local
projection. Each row contains `x y` in the range `[-16384, 16383]`, so a
coordinate difference fits the signed 16-bit LUT domain. `reference.csv` contains the
projected double-precision distance and the fixed-point and double-precision
levels for each row.

Run A and B in separate terminals, starting A first.

```bash
OMP_NUM_THREADS=1 build/case_studies/PROXIMITY_BENCH r=2 p=34000 i=build/proximity_data/a.txt o=build/levels.csv n=100
OMP_NUM_THREADS=1 build/case_studies/PROXIMITY_BENCH r=3 p=34000 i=build/proximity_data/b.txt n=100
```

Use `protocol=legacy` on both sides for the legacy DPF and comparison baseline.
Both sides use `s=4` and `radii=50,100,500,1000` by default. For custom radii or
scale, pass matching options to the preprocessor and both parties. Use `n=`
and `offset=` to select a slice of the input files. `batch=` controls how many
pairs are preprocessed before evaluation and defaults to 100. Each party prints
CSV metrics for offline, online, and the final one-way output transfer. Only A
writes the levels. For total communication, sum `direct_bytes_received` and
`sci_bytes_sent` across both parties. The direct receiver counts account for
the separate Peer sockets, and the SCI sender counts account for auxiliary
channels. `peer_bytes_sent` is the existing Peer diagnostic counter. Include
the final output transfer when measuring online completion at A. Each dFSS
batch opens all LUT masks together, then opens all MIC masks together. This
uses two masked openings per batch and one output transfer per input slice.

In an OpenMP build, use `OMP_NUM_THREADS` to vary the number of threads available
to the primitives. For multiple concurrent pairs of processes, use disjoint
input slices, distinct output files and base ports at least 101 apart. For
example, four pairs can share the LAN namespace with `n=250 batch=250`, offsets
0, 250, 500, and 750, and base ports 34000, 34200, 34400, and 34600. The
single-process-pair comparison uses `n=1000 batch=250`.
For the WAN run on 100 input pairs, use `n=25 batch=100` with offsets 0, 25,
50, and 75 and the same base ports. The single-process-pair comparison uses
`n=100 batch=100`.

For the 32-process-pair WAN run on 1,000 input pairs, start all process pairs in
one WAN namespace with `OMP_NUM_THREADS=1` and `batch=100`. For worker index
`w` from 0 to 31, use base port `18000 + 200*w`, offset `1000*w/32`, and
pair count `1000*(w+1)/32 - 1000*w/32` with integer division. Use a unique
output file for each worker and concatenate the levels in worker order,
keeping one CSV header. Sum the communication across all workers and time
the run from launching party B's workers to completion of all workers.
Keep the base ports and their auxiliary ports outside the system's automatic
client port range.

### Lab network profiles

On Linux, create a private loopback interface for a benchmark pair in its own
network namespace. Keep the shell open and note the PID printed by `echo`.

```bash
unshare -Urn bash
ip link set lo up
echo "$$"
```

Apply the LAN profile in this shell.

```bash
tc qdisc add dev lo root handle 1: tbf rate 400mbit burst 4mbit limit 10mb
```

Create a separate namespace for WAN and apply these two rules.

```bash
tc qdisc add dev lo root handle 1: tbf rate 150mbit burst 2mbit limit 5mb
tc qdisc add dev lo parent 1:1 handle 10: netem delay 15msec
```

The default netem queue holds 1,000 packets. For the 32-process-pair run with
a larger queue, set `netem limit 20000 delay 15msec` in the second rule. The
bandwidth and delay settings stay the same. Record the queue size with the
results and use `tc -s qdisc show dev lo` to check for drops.

In each party's terminal, join the chosen namespace before running its command.

```bash
nsenter -t "$namespace_pid" -U -n --preserve-credentials bash
tc qdisc show dev lo
```

### Checking the output

For the example run, verify the secure output against both reference columns.

```bash
paste -d , build/proximity_data/reference.csv build/levels.csv |
  awk -F , 'NR > 1 && $5 != "" {n++; fixed += ($3+0 == $5+0); real += ($4+0 == $5+0)}
             END {print "pairs", n, "fixed matches", fixed, "double matches", real;
                  exit (n != 100 || fixed != n)}'
```

### MP-SPDZ

From an MP-SPDZ checkout with `semi2k-party.x` built and two-party SSL set up,
copy the program and party inputs into their usual locations. The program
uses the same 16-bit public table for both secret coordinate differences and
applies the same strict threshold comparisons. Each lookup splits the
secret index into a row and a column and selects both without opening them.
Compile with `-M` to preserve memory instruction order in the lookup.

```bash
cp /path/to/dealerless-FSS/test/case_studies/proximity.mpc Programs/Source/proximity_lut.mpc
cp /path/to/proximity_data/a.txt Player-Data/Input-P0-0
cp /path/to/proximity_data/b.txt Player-Data/Input-P1-0
./compile.py -M -R 64 proximity_lut 8
```

For long lists, put the space-separated radii in a short file name in the
checkout root and compile with `./compile.py -M -R 64 proximity_lut 8 4 @radii.txt`.
This keeps the generated program name within the filesystem limit.

Run the parties in separate terminals. The vector of levels is printed by
player 0. Timers 1 and 2 cover evaluation and private output, respectively.
Use `-v` for the runtime's offline and online phase breakdown with live
preprocessing.

```bash
./semi2k-party.x -v -N 2 -p 0 proximity_lut-8
./semi2k-party.x -v -N 2 -p 1 proximity_lut-8
```

On the lab host, compare those eight output levels with the first eight
fixed levels in `reference.csv` before building larger runs.
