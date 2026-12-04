# RegionVM 源语义参考验证

只读函数表中具有固定整数参数和整数返回值的外调可用 `regionvm-source-replay --reviewed <项目> <报告目录> call` 重放。标准输入每行先写原入口 RVA 和 Win64 参数，再写 `->` 和按动态调用次序排列的应答。每个应答由调用点 RVA、描述符 ID 及外调返回值组成，数值用十六进制。例如 `1000 1 5 -> 1012 Debit fffffffa` 向 `0x1000` 入口传入 1 和 5，给该次 `Debit` 调用提供 32 位结果 −6。回放从原 PE 的只读表槽读取目标地址，实际选到 `Debit` 后才消费该应答。输出中的 `external_responses` 记录供给的值，`effects` 记录源调用及续点上的实际执行。原生 DLL 的返回和外部写入应另行观测。

双线程回放用 `regionvm-source-replay --scheduled-pair <DLL> --symbol-rva <入口一> <RVA> --symbol-rva <入口二> <RVA>`。标准输入第一行依次写共享内存的初始十六进制字节串和各步的 `线程号@原指令RVA`，例如 `0000000000000000 0@1027 0@102b 1@1004 1@1010`。随后两行分别写对应入口名和四个十六进制 Win64 整数参数。参数可使用 `6000` 指向共享区起点。输出记录两套寄存器的返回值、逐步的共享读写及最终字节。指定的顺序只有在原生执行中也有对应观测时，才可列为原生对照。

Windows Debug x64 的 `build.bat -Target Test -Configuration Debug` 在既有套件之后运行 [regionvm-fixtures.proj](../fixtures/regionvm-fixtures.proj)。该项目构建本次原生夹具和源参考工具，再读取当次 PE 和 MAP 运行差分。测试调度器在 `tmp/regionvm` 下为每次运行创建输出目录。

在 Visual Studio x64 开发者提示符中可直接运行同一个项目。已构建的夹具和参考工具可用 `Replay` 重跑。`Proof` 使用 [依赖锁](../../../tools/regionvm/dependencies.lock.json) 指定的 Windows x64 Z3。可用 `RegionVMSolver` 指向同一个锁定发行包中的已解压 `z3.exe`。执行前会验证可执行文件及同目录 `libz3.dll` 的版本和 SHA-256。

```bat
msbuild tests\regionvm\fixtures\regionvm-fixtures.proj /t:Test /p:Configuration=Debug /p:Platform=x64
```

`reference/native-reference.json` 关联原生观测清单、输入 PE、MAP 和参考工具的 SHA-256。故障样本使用原生观测的初始输出槽字节，比较三个末槽、真实 RVA 和完整跟踪标志定义掩码。Windows 异常上下文中的 RF 由原生侧单独记录。`reference/reference-trace.log` 含每个实际执行效果的站点、宽度、地址、结果类型和顺序令牌。`reference/control-reference.json` 记录循环及私有调用结果。

`verify_native.py --mutation initial-output-byte` 故意变更除零样本的首个输出初值字节。`--mutation defined-af` 将一个 CMOV 源图的未规定 AF 改成常量定义。两种变更均应退出 1，并保存首个差异与具体重放输入。

`repeat-move/repeat-move-reference.json` 记录 REP MOVSB 和 STOSB 的提交字节、剩余计数、触发读写的原 RVA 和方向标志。`abi-reference/reviewed-abi-reference.json` 从普通 Core 的审核结果取回可重放外调，比较同一栈后备与独立回调帧、调用方整段缓冲区、返回值和故障前提交的内存。撤去审核结果的对照用例必须在调用环境之前停止。

`proof/proof.json` 记录逐个公式的前提哈希、查询、结果和反例。私有返回实例的输入域限定为原生见证的调用续点。任意深度的帧保持、任意重定位基址和源与候选区域的循环等价需要各自的证明义务。

## 普通 x64 直线区域的接口等价

将普通 Debug 构建生成的 `source-analysis.json` 与 `source-lift.json` 一起传给 [直线区域验证工具](../../../tools/regionvm/verify_straightline_source.py)。工具核对同一运行的两个报告、原始 PE 和 MAP 的散列，以及每条指令在原始 PE 可执行节中的字节。在仓库根目录运行以下命令，其中 `--reports` 指向包含两个报告的单次运行目录。未使用 MAP 时省略 `--map`。`--region` 可重复用于选择区域，默认验证原始分析中所有具名区域。

```bat
python tools\regionvm\verify_straightline_source.py --image original.dll --map original.map --reports reports\RUN_ID --solver PATH_TO_Z3_EXE --output proof
```

适用指令包括 32／64 位寄存器 `MOV`、寄存器与立即数的 `ADD`、`SUB`、`AND`、`OR`、`XOR`、使用基址寄存器及可选位移的普通存储，以及 `RET`。每个公开入口独立建立证明，涵盖其全部原始指令及源 SSA 续接。在同一初始寄存器和逐字节内存下比较成功运行中的公开 `RAX`、返回地址读取和目的地址，以及写入的地址、宽度、值和顺序。写入与返回地址槽发生别名时，返回读取此前提交的字节。故障、异常、并发、其它寄存器和标志的公开观察、保护候选及产物等价仍需各自的证明。

`proof.json` 记录输入与验证工具的散列、求解器身份、区域及公开入口、查询结果和首个观测差异。退出码 `0` 表示已证明，`1` 表示存在模型反例，`2` 表示输入无效、未建模或未证明。反例查询和对应的寄存器、返回槽初始字节一起保存在输出目录。重复使用输出目录时，按内容散列命名的查询继续供历史报告核对。
