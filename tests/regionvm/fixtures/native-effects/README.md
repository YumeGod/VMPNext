# M2.2 Win64 原生效果对照

从 Visual Studio x64 开发者命令行构建自己的 Debug DLL，然后使用 Windows 装载器运行观测。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --suite native-effects --output <new-evidence-directory>
```

附加 `--console .\bin\64\Debug\VMProtectCon.exe` 会从同一 DLL 生成原始项目，对照实际 `source-lift.json` 的逐指令覆盖与效果边。

清单保存每个效果的原始指令、RVA、文件偏移和本次观测。AL、AH、AX、EAX 写入、各位宽 ADD、移位输入、DF、同址与重叠访存、XCHG 和 LOCK 操作均有独立比较。通用寄存器保存全部 64 位。PUSHFQ 和 LAHF 读取的标志仅按登记的定义位核对。未定义位保留原始观测并排除在比较之外。

只读页上的两种 LOCK CMPXCHG 比较失败均触发写访问违规。32 位比较在可写页成功时保留 RAX 高半部，失败时 EAX 写入更新低半部并将高半部清零。使用 NOACCESS 页时，CMOVNE 在两种条件下均触发读访问违规。SEH 捕获器记录 Windows 异常码、原始 RVA、访问类型及故障现场的 RAX 和 EFLAGS。除零单独对照已完成的正常除法和中断时未发生的结果写入。[Intel 指令参考](https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf#page=318) · [Windows 异常记录](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)

ROL、ROR、SHL、SHR 和 SAR 的内存形式覆盖四种操作数宽度、可写页、只读页和 NOACCESS 页。可写页使用 Windows WriteWatch 检查掩码零计数的同值写回。保护页核对原指令位置、写访问违规、周边原始字节和故障前状态。清单包含 CL、立即数和隐式一位编码。

IDIV 的断言覆盖 8、16、32、64 位寄存器与内存除数，逐例检查双宽被除数、完整结果寄存器及原定义位。只读页允许取除数，NOACCESS 页在零除或商溢出检查之前触发读访问违规。清单分别保存 Windows 的零除和商溢出异常码及其故障现场。

这组运行记录原生行为。语义提升覆盖和保护产物执行分别由各自的证据记录。
