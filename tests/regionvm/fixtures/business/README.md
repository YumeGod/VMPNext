# Win64 RegionVM 贯通业务夹具

从 Visual Studio x64 开发者命令行运行统一的夹具入口。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --suite business --output <new-evidence-directory>
```

同一组运算目标构建为 Debug EXE 和 DLL，两者实际导入 `region-ledger.dll`。输出留存 PE、PDB、原 MAP、反汇编、逐命令日志、原生观测以及 `ordinary/exe/`、`ordinary/dll/` 的普通项目。每份项目旁边都有相应输入、MAP 和导入模块。固定调用点从本次 PE 计算。两种项目入口都可以在发布前状态下用实际 CLI 观察。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --suite business --manifest <native-business-manifest.json> --console .\bin\64\Debug\VMProtectCon.exe --output <new-observation-directory>
```

| 范围 | 冻结输入和原生结果 |
| --- | --- |
| §7 最小贯通 | 活跃值 a、b、n 的循环，选择性原生 32 位读、内部调用及导入后的同步回调。零次、一次和多次迭代，未选中的坏地址，真实读取故障，以及两个 Windows 线程各 64 次重放。 |
| C02 控制与私有调用 | 两个公开入口、分支合流、临界边、两个值交换、回边、相同私有调用的两个续点、嵌套递归及不同原生退出。 |
| C07 记录流 | 两个真实且不导出的私有函数，条件记账可改写下一条和递归进入。输入输出同址、异址、空批、早停、数据错误与记账错误后的部分提交都有逐字节结果。 |
| 全区域多候选 | C02 和 C07 的原区域带跨块值、私有调用和循环。固定项目 seed 保留供候选复验。 |
| 多输出电路 | 算术和进位同时影响后续数值，溢出改变控制选择。 |
| 双臂纯窗口 | 两个无内存效果的计算臂经共同合流影响后续迭代，两种条件各有固定输入。 |
| 私有对象扫描 | 32 字节无逃逸源局部，覆盖同一逻辑长度的两处合法索引、跨单元及 1/2/4/8 字节写、尾部、零长度及越界返回。 |

`cases.json` 固定公开输入。独立业务模型核对真实原生输出、失败代码、记录字节和回调顺序。机器码清单留存原 RVA、文件偏移、指令字节、私有调用续点和物理 IAT。当前原生动态 PC 观测覆盖实际 fault 位置。完整 SourceIR 参考执行、发射容器、机制选中和受保护 PE 执行各有独立的证据字段。
