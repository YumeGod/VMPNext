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

适用指令包括 8／16／32／64 位普通 `MOV` 读写、从字节和字读取的 `MOVZX`、寄存器与立即数的 `ADD`、`SUB`、`AND`、`OR`、`XOR`，以及 `RET`。内存操作数可用通用寄存器寻址，带可选的比例索引和位移，也可用 64 位 RIP 相对寻址。对于 RIP 相对数据，原生侧把原指令结束处的 RVA 加上有符号 `disp32`，SSA 侧使用 `ImageAddress` 表示的 RVA。两侧各自加上同一个任意 64 位映像基址，再比较有效地址。执行期间原始指令字节保持不变。带 `0x67` 的指令指针相对寻址按未证明处理。

每个公开入口独立建立证明，覆盖全部原始指令及其源 SSA 续接。SIB 比例索引的 SSA 表达式支持 `MulLow` 和带常量计数的 `ShiftLeft`。正常查询比较公开 `RAX`、返回地址读取及返回目的地址，并按顺序比较每次读取与写入的原 RVA、方向、地址、宽度和值。两侧从同一任意初始寄存器和逐字节内存开始。读取使用此前成功写入后的内存，允许访问区间相同、部分重叠或分离，包括映像数据与寄存器寻址的访问重叠，以及写入与 `RET` 的栈槽重叠。

加上 `--memory-faults` 可同时验证首次内存访问失败。对每个入口，工具让同一个顺序环境在指定序号首次返回失败，分别约束各个可发生的序号生成查询。查询核对实际源故障出口的原 RVA，以及失败请求的原指令、方向、有效地址、宽度和待写值。此前访问继续按原顺序，成功写入留在逐字节内存中。退出内存取失败访问之前的状态，失败写入及后续访问均不提交，也不发生公开返回。地址指这次访存请求的基址。OS 提供的具体故障字节、寄存器及标志现场、异常派发与展开、并发及保护产物等价另需证明。

`proof.json` 记录输入与验证工具的散列、求解器身份、区域及公开入口、查询结果和首个观测差异。指定 `--memory-faults` 时，`normal_status` 记录正常查询状态，`memory_faults.outcomes` 逐个记录首次失败序号、两侧故障位置和查询，入口总状态要求两类查询都通过。退出码 `0` 表示已证明，`1` 表示存在模型反例，`2` 表示输入无效、未建模或未证明。反例保存可直接运行的 `.model.smt2`、入口寄存器、映像基址 `image_base` 和两侧已完成读取使用的初始字节。重复使用输出目录时，按内容散列命名的查询继续供历史报告核对。

以 `record-window.dll`、对应 MAP 和 `record-window` 区域的普通 Debug 归档运行时，公开入口 `UpdateRecordWindow` 的证明覆盖 12 条指令。加上 `--memory-faults` 生成 9 个首次失败查询，第 4 个是 RVA `0x1014` 的 RIP 相对 32 位读取，目标位于原映像 RVA `0x2000`。

为原始 `native-effects.dll` 的 `M22Alias8/16/32/64` 和 `M22Store8/16/32/64` 建立同一次普通 Debug 构建归档后，可运行定向回归。回归复跑八个正常查询和 32 个首次失败查询，再检查重叠读取滞留旧值、故障出口 RVA 或令牌错误、以及最终结果相同的两次写入换序。

```bat
python tests\regionvm\replay\verify_straightline_memory.py --image native-effects.dll --map native-effects.map --reports reports\RUN_ID --solver PATH_TO_Z3_EXE --output memory-proof-check
```
