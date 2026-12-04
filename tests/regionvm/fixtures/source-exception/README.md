# Original Win64 C exception replay

`BuildNativeFixtures` builds the C caller, the imported callback wrapper and
the native observer. The observer records the divide fault's exception code
and original RVA, then returns `EXCEPTION_CONTINUE_SEARCH` so Windows still
dispatches the original C handler. The observable comparison covers the fault
sequence and public return. The source trace records cleanup and handler
execution.

`Replay` runs the ordinary `--reviewed` entry for the two callback inputs and
for an original nonconstant filter. The filter must be diagnosed as unmodeled
at an original RVA. Each case records its input, binding and replay command,
and distinguishes a match, an observed difference, an unmodeled source case
and a tool failure. The report keeps the first differing observation and its
preceding reference effects. The input control replays divisor 7 against
the observation for divisor 4 and requires a return mismatch.

To run only this fixture in a Visual Studio x64 Developer Command Prompt,
choose a fresh output directory:

```text
msbuild tests\regionvm\fixtures\regionvm-fixtures.proj "/t:BuildSourceException;ReplaySourceException;ReplaySourceExceptionControl" /p:Configuration=Debug /p:Platform=x64 /p:RegionVMFixtureOutput=tmp\regionvm\source-exception-check
```
