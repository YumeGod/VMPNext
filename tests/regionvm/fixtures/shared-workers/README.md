# Shared Win64 counter and publication flag

The standard `regionvm-fixtures.proj` Build and Replay targets include this
fixture. To run only this fixture from the repository root in an x64 Visual
Studio Developer Command Prompt, choose a fresh fixture output directory and
run:

```text
msbuild tests\regionvm\fixtures\regionvm-fixtures.proj "/t:BuildSharedWorkers;ReplaySharedWorkers" /p:Configuration=Debug /p:Platform=x64 /p:RegionVMFixtureOutput=tmp\regionvm\shared-workers-check
```

The `shared-workers` output directory contains the original C worker DLL, PDB,
MAP and disassembly, the native driver, and the observations and command logs
in `shared-workers-manifest.json`. The driver starts two Windows threads over
the same counter and flag. Its events allow one worker to finish before the
other runs. Each worker returns the counter and flag values it observed in
its atomic operations. Those values, together with the order of operations
inside each worker, show how the two native orders differ.

`shared-workers-reference.json` binds the native manifest and the reference
executable by hash. It records both comparisons at the original atomic
instruction RVAs with the worker, width, order, old value and committed
value. A third order lets the acquirer read the flag between the publisher's
two atomics. The reference runs that order twice, with no native observation.
