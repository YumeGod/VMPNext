# M2.1 Win64 源所有权夹具

这组公开工程输入使用一个自包含的 Win64 Debug DLL。MASM 固定回边、分支、直接调用、内部入口和有限跳表。C++ 及链接器产生真实导出、TLS、DIR64 重定位、Guard CF 表和带处理器的 x64 展开记录。`contract.json` 预登记源码层的正常结果与前端判定，`run_fixture.py` 从当次 PE、原始 MAP 和 `dumpbin` 验证字节、地址及元数据，并通过 Windows 装载器执行 DLL 的正常公开入口。[PE 格式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [Guard CF 构建选项](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard?view=msvc-170) · [x64 展开元数据](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)

从 x64 Visual Studio 开发者命令行执行，指定新输出目录。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --output <new-evidence-directory>
```

传入 `--suite all` 可在同一新目录执行源码归属、原生效果和外调夹具。命令可选 `--console .\bin\64\Debug\VMProtectCon.exe` 复验对应的普通 CLI 报告。

实际使用 `ml64`、`cl /Od /MTd /Z7 /guard:cf` 及 `link /DLL /MACHINE:X64 /DYNAMICBASE /GUARD:CF`。`projects/` 保存九个原始 `.vmp` 输入，构建时核对项目与独立合同，并复制到各自 DLL 和 MAP 的旁边。输出还包含 DLL、原 MAP、PDB、逐命令日志、`dumpbin` 的汇编与元数据，以及 `source-ownership-manifest.json`。清单带 SHA-256、实际工具版本、元数据表项字节、逐 RVA 指令和可复核的文件偏移。

传入 `--console` 后会在同一次运行中验证普通 Debug x64 CLI。还可通过 `--manifest` 重用已经生成的 DLL、MAP 和项目，将复验写入新的输出目录。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --console .\bin\64\Debug\VMProtectCon.exe --manifest <source-ownership-manifest.json> --output <new-replay-directory>
```

普通 CLI 按原始 DLL、同目录 MAP 和公开项目逐项运行。复验将产品报告与独立清单逐 RVA 对账，检查所有报告指令的文件偏移和原字节，并保留实际退出码、CLI 摘要、诊断、构建报告与既有输出的前后摘要。接纳所有权的工程随后在后端就绪检查处退出。`source-ownership-console.json` 记录每一项结果。任一差异使重放器返回非零。

| 项目 | 前端应核对的合同 |
| --- | --- |
| `loop-private-call` | `M2Entry` 的回边和菱形分支，向同区域 `M2PrivateHelper` 的直接调用与独立返回续点。`M2OutsidePublic` 向 `M2Alternate` 的来边要求公共入口。 |
| `one-owner-shared-tail` | 同一区域的两条来边复用一份 `M2SharedTail` 执行字节。 |
| `two-owner-shared-tail` | 两个区域根指向同一原生尾块，须定位两条来源边及争用地址。 |
| `outside-interior` | 未选中入口 `M2OutsideJump` 跳入 `M2InteriorOwner` 的未批准内部指令。 |
| `middle-first`、`middle-last` | 人工 MAP 符号 `M2Misaligned` 的 RVA 是 `M2Entry + 2`。两种根顺序都应拒绝。该输入使用字节完全相同的 DLL 与单独的合成 MAP。 |
| `unbounded-indirect-call` | 普通 CFG 分派现场从入参收到应用回调，实际栈/寄存器序列提供未知目标集合。 |
| `bounded-indirect-table` | 将 `ecx` 零扩展后以无符号上界 2 检查，只读表包含三个槽和两个目标，重复槽独立登记。 |
| `data-export-as-code` | `M2RelocatedEntry` 是导出数据槽，导出及 DIR64 各自提供来源，选择该槽为代码入口应拒绝。 |

`.gitattributes` 为源文件、回放器、合同和九份项目固定 LF。隔离的 Git 索引在 `core.autocrlf=true` 时重新检出 17 份文本，随后重建。共享检出和临时检出的 DLL SHA-256 均为 `6d4fc50cd0e29be2bb14e69371007ef5066b168a2d071f573def7b6e0d65334f`，原 MAP 均为 `428d9ef3b778ff72327c5fc9580fef283963ec5fe67903bd30674b9a617294c0`。九份项目和配对 MAP 逐项摘要一致。PDB 按实际生成文件逐次留存。原生清单含 27 条逐字节见证、11 条直接边、12 个导出、68 个 Guard CF 条目、5 项指定展开和一次 TLS 回调的地址及槽位。

正常装载验证 18 项数值输入、TLS 标记、一次函数指针调用及装载后的数据导出指针。PE 首选基址为 `0x180000000`，清单保留实际非首选装载基址及只读输入摘要。

`tmp/regionvm/m2-source-ownership-replay-debug/` 收录本次 Debug x64 的原生重建和普通 CLI 重放。九份工程的 257 项断言通过。三个正例的所有权获接纳，后续在 `backend-not-ready` 处停止。三个接纳报告各有 53,730 条经原文件核对的指令、61,677 条边、56 条未证明的域外间接转移。六个负例各自命中预期诊断。九次调用的既有 DLL SHA-256 和最后修改时间均原样保留。受保护产物执行尚未开始。

该次 CLI SHA-256 为 `6fcb249f3b3926692a247df83839339f2d8cf92b23d5e927e70af49a7ecced6a`。原生清单 SHA-256 为 `db14e29fa1a7a0bb42f93aeb4acf31beb8252b4413467c0caab1f0b76939fe4f`，普通 CLI 对账清单为 `690d86790b4f8c15b7a3351c4c622b61d76b3ceb8c35c16bdea54f9b89df6c7b`。
