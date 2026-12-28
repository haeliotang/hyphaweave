<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hyphaweave-mono-inverse.svg">
    <img src="assets/hyphaweave-mono.svg" width="120" alt="Hyphaweave — Two threads, braided">
  </picture>
</p>

# Hyphaweave

**独立系统之间的公共线。**

Hyphaweave 定义 `weave-record/1`：一种在相互独立的系统之间交换与引用记录的格式。记录导出为同一套公共格式，收下时原样保存；跨系统引用一律是「来源 + id + 摘要」。每个项目的内部存储仍归它自己。本仓库包含 `weave-record/1` 的规范、JSON Schema、一致性测试向量与 Python 参考核验器。

## 状态：1.0 版（稳定）

在使用本仓库的任何内容之前，请先读这一段：

- **1.0 版，已稳定。** `weave-record/1` 现为 1.0 版（Inceptless 决定 2026-12-05 #2、2026-12-06 #1）。自此版起适用规范 §0.3 的兼容承诺；冻结回归集 `vectors/frozen/v1.0/` 的用例及其结论永不改变。
- **已验收。** `weave-record/1` 已通过相互独立的项目之间的 J1（Koinoweave → Traceweave，2026-11-25）与 J2（Axioweave → Koinoweave，2026-12-05）往返验收，由接收方核验容器。往返验收及其适配器在各项目自己的仓库里，不在本仓库。
- **两个实现：Python 参考实现与 Rust；两个实现都已跟进修订 3（含 S2 一轮及其修订 S2-FIX1 至 S2-FIX6 与补充 S2-FIX2b）。** Python 参考核验器在 `verifiers/python/`；第二个独立实现（H1 里程碑，`verifiers/rust/`）只依据规范与一致性测试向量写成，它的修订 H1-FIX1 至 H1-FIX2B 实现了规范修订 3 及其后的 S1 各轮；它记下的发现（`docs/h1-findings.md`）促成了修订 3 的 S2 一轮（决定 2026-11-15 #8）及其修订 S2-FIX1、S2-FIX2（决定 2026-11-15 #18、#22）、补充 S2-FIX2b（决定 2026-11-15 #32）、S2-FIX3（决定 2026-11-16 #1）与 S2-FIX4、S2-FIX5、S2-FIX6（决定 2026-11-16 #4、#9、#13），两个核验器现在都已实现（Rust 跟进片 H1-S2 至 H1-S5，决定 2026-11-15 #20 与 2026-11-16 #10、#13、#14），以及 blob 错误码的 S3 一轮（决定 2026-11-16 #44）及其修订 S3-FIX1、S3-FIX2（决定 2026-11-17 #5 与 2026-11-18 #2、#3），以及签名层两处分歧的 S4 一轮（决定 2026-11-18 #4）、吊销层与 zip 符号链接的 S5 一轮（决定 2026-11-18 #20）及其修订 S5-FIX1（决定 2026-11-19 #7 (10:20)）、S5-FIX2（决定 2026-11-20 #10）、S5-FIX3（决定 2026-11-21 #3）与 S5-FIX4（决定 2026-11-23 #3），以及三值吊销阶梯与 H1 余下各族的 S6 一轮（决定 2026-11-28 #5），以及 1.0 版的 V1 一轮（决定 2026-12-06 #1），以及 v1.0.1（决定 2026-12-09 #13、#20），以及 v1.0.2（决定 2026-12-12 #16、2026-12-13 #1）与 v1.1.0（决定 2026-12-28 #17、2026-12-29 #1、#2）：各自通过全部 1058 条主向量与 202 条冻结回归向量（冻结集须加 `--spec-version 1.0` 运行），两份报告在每个用例上逐字节相同（闸门 3 允许清单为空）。通过同一套向量是必要条件，但不足以证明「只看规范就能实现这个格式」。
- **已有第 2 版草案。** `weave-record/2`（草案 0.2，未采纳、未冻结）加入混合后量子签名、可跨密钥和算法延续的身份，以及覆盖签名的时间戳。两个核验器只在给出 `--policy` 时才核验它。第 1 版不变，它的验收也不延续到第 2 版。请勿用草案保存真实记录。见 [`security/PQC-MIGRATION-REPORT.md`](security/PQC-MIGRATION-REPORT.md)。
- **默认采用正文第 1.1 版；第 1.0 版有三个已知弱点。** 在第 1.0 版下，被盗密钥做出的签名可能被判为 `valid`：时间戳回执不覆盖签名（[S-01](security/advisories/S-01-advisory-DRAFT.md)），撤销按其自称的时间排序（[S-19](security/advisories/S-19-advisory-DRAFT.md)）；另外，只在轮换记录里出现过的密钥可以自称任何类别签名，并通过已提供的密钥集（[S-20](security/advisories/S-20-advisory-DRAFT.md)）。自 1.1.0 起两个核验器默认按第 1.1 版判定，三者都被堵上，**判定结果因此会变**：带 `key-compromise` 撤销的密钥做出的签名一律拒绝，没有声明的密钥做出的签名一律不予验证。加 `--spec-version 1.0` 可取回第 1.0 版的判定。这些发现出自 AI 审查，不是独立审计；该轮审查留下的未决事项见 [`security/reviews/2026-12-28-second-round.md`](security/reviews/2026-12-28-second-round.md)。
- **已公开，从本仓库安装。** 仓库是公开的。核验器尚未发布到 PyPI，只能从本仓库安装。`.github/workflows/ci.yml` 运行本 README 下方的本地闸门及其他检查；本 README 不声称某次 GitHub Actions 运行已经通过。
- **范围仅限 H0。** 本仓库没有离线传输件，没有各项目的导出/导入适配器，也没有任何网络服务。
- **经过独立复核后的修订。** 本快照包含 H0 修订 1（决定 2026-11-10 #34）、修订 2（决定 2026-11-10 #42）与修订 3（决定 2026-11-11 #2），以及修订 3 之后的五轮修订 S1-FIX1 至 S1-FIX5（决定 2026-11-11 #5、#12、#14、#16 与 2026-11-12 #1、#2、#3）和 S2 一轮及其修订 S2-FIX1 至 S2-FIX6 与补充 S2-FIX2b（决定 2026-11-15 #8、#18、#22、#32 与 2026-11-16 #1、#4、#9、#13），以及 blob 错误码的 S3 一轮及其修订 S3-FIX1、S3-FIX2（决定 2026-11-16 #44、2026-11-17 #5 与 2026-11-18 #2、#3），以及 S4 一轮（决定 2026-11-18 #4）、S5 一轮（决定 2026-11-18 #20）、S6 一轮（决定 2026-11-28 #5）与 1.0 版的 V1 一轮（决定 2026-12-06 #1）：独立复核发现了线协议语义缺陷，修订改变了格式规则、错误码表、信任根模型、资源上限、核验器与测试向量。修订 3 回应第二个（Rust）实现的复核——该实现在自己的分支上依据较早的文本运行；随后的 S1 各轮修掉了后续复核在修订后文本与 Python 核验器里发现的缺陷；S2 一轮收口了第二个实现记下的含糊处与 Python 缺陷（其中一处有安全含义：被泄露钥签名的密钥声明，在唯一能救援它的回执失效时仍被判为有效）；S3 一轮让每种 blob 违规只有一个码，S3-FIX1 收掉了复核与差分模糊测试找出的两个核验器之间的其余分歧（其中一处有安全含义：Rust 核验器对名为 `../x/` 或 `/abs/` 的 zip 目录项跳过了路径安全检查，判容器有效）；S3-FIX2 又收掉了 S3-FIX1 窄核找出的一处（Rust 核验器把带 DOS 目录属性、名字不以 `/` 结尾的零数据项当成目录项，于是接受了没有 blob 清单却含 `blobs/sha256` 的 zip），并让 `N_READABLE_PRESENT` 与 zip 中央目录里各项的先后无关（参考核验器原本就如此）；S4 一轮收掉了差分模糊测试找出的签名层两处旧分歧：哪些声明让一把钥算「声明为 human」（`N_NO_HUMAN_SIGNATURE`，改的是参考核验器），以及一条吊销记录在 Rust 核验器里的结论取决于它计算密钥状态的先后；S5 一轮收掉了吊销层的旧分歧：参考核验器让容器里的吊销作用到 keyset 声明的签名上，Rust 核验器按 `(recorded_at, 记录摘要)` 逐条判定吊销、每条只对照排在它前面的吊销所形成的密钥状态，并只从通过 §9.4 的声明建立信任与有效期窗口；两个核验器都把 Unix 模式为符号链接的 zip 项当符号链接，不论生成它的主机。V1 一轮定下了此前仍标为 PROVISIONAL 的实现形状，追认了此前标为可推翻的裁定，定下了容器 `records/` 中哪些文件属于核验上下文，让两个核验器在时间戳续期链的顺序与 `vectors` 目标无法运行的用例上一致，并把回归集定为正式冻结的 `vectors/frozen/v1.0/`。详见 [`CHANGELOG.md`](CHANGELOG.md)。

Python 核验器是参考实现，不是产品：它的用途是让规范可被测试、给第二位实现者一个对照物；格式由规范与测试向量规定，而非由本软件包规定。

## 仓库内容

| 路径 | 内容 |
| --- | --- |
| [`spec/weave-record-1.md`](spec/weave-record-1.md) | 规范性文本（RFC 2119 关键词），覆盖记录信封、引用、容器、擦除与授权。 |
| [`spec/kinds/`](spec/kinds/) | 每个已登记 `weave.*` 种类一页。 |
| [`spec/error-codes.md`](spec/error-codes.md) | 封闭的错误码与通知登记表。 |
| [`spec/offline-verification.md`](spec/offline-verification.md) | 只用常见工具（`sha256sum`、`openssl`、JSON 查看器）手工核验一个 L0 容器的步骤。 |
| [`spec/weave-record-2.md`](spec/weave-record-2.md)、[`schemas/v2/`](schemas/v2/)、[`vectors-v2/`](vectors-v2/) | 第 2 版**草案**：正文、schema、测试用例。 |
| [`security/`](security/) | 密码架构、策略、清单、审计、威胁模型、迁移、残余风险、验证报告（英文）。 |
| [`schemas/`](schemas/) | 信封、引用、清单与已登记种类的 JSON Schema 2020-12。 |
| [`vectors/`](vectors/) | 正、反一致性测试向量，1.0 版冻结回归集，故意公开的测试密钥，以及官方外部测试数据的来源记录。 |
| [`verifiers/python/`](verifiers/python/) | `hyphaweave_verify` 1.1.0 与 `hyphaweave-verify` 命令行。 |
| [`tools/`](tools/) | 独立的向量生成脚本（不 import 核验器）与各闸门脚本。 |
| [`docs/positioning.md`](docs/positioning.md) | 非规范性的定位文档：范围、非目标、职责边界与风险。 |
| [`docs/open-questions.md`](docs/open-questions.md) | 决定 2026-11-10 #34、#42 与 2026-12-13 #1 已裁定的问题（Q1–Q34），以及 1.0 版之前标为 PROVISIONAL 的实现形状选择。 |

## 使用核验器

核验器需要 Python 3.11 或更新版本，运行时不联网。它的 JSON 报告是确定性的：同一输入在任何机器上输出相同的字节。

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -c verifiers/python/constraints.txt -e "verifiers/python[dev]"
```

H0 构建所用的精确依赖版本固定在 [`verifiers/python/constraints.txt`](verifiers/python/constraints.txt)；只有该文件与 `pyproject.toml` 中固定的版本有保证。S1 各轮在本机用 Python 3.12（CI 所用版本）与 Python 3.14 跑过全部闸门，结果逐项相同；Python 3.11 未实测。3.12 工作流定义在 `.github/workflows/ci.yml`，本文件不声称它已在 GitHub 上通过。

命令行接口如下：

```bash
hyphaweave-verify record <file> [--keys <dir>] [--spec-version <1.0|1.1>] [--json]
hyphaweave-verify container <dir|zip> [--keys <dir>] [--tsa-trust <pem>] [--previous <dir|zip>] [--spec-version <1.0|1.1>]
hyphaweave-verify vectors <dir> [--tsa-trust <pem>] [--spec-version <1.0|1.1>]
hyphaweave-verify --help
hyphaweave-verify --version
```

`--spec-version` 选择规范正文的版本，默认 `1.1`；`--spec-version 1.0` 给出第 1.0 版的判定，冻结回归集须用它运行。按第 1.1 版做出的报告带有成员 `"spec_version": "1.1"`。

例如，在仓库根目录下：

```bash
# 核验单条记录，用外部密钥生命周期记录作为上下文
hyphaweave-verify record path/to/record.json --keys vectors/keys/keyset

# 核验容器目录或 zip（此处未提供时间戳信任锚）
hyphaweave-verify container path/to/container

# 一致性测试向量；冻结回归集也用目录参数
hyphaweave-verify vectors vectors
hyphaweave-verify vectors vectors/frozen/v1.0 --spec-version 1.0
```

`--keys` 指向一个密钥生命周期记录目录（取其顶层名字以 `.json` 结尾的全部条目），用于提供公钥及其声明状态，不属于被核验的容器。`--tsa-trust` 提供 L2 时间戳信任锚（一个 PEM 证书文件）。`--previous` 给出链上的上一份容器（目录或 zip），用来接上链：只读它的 `manifest.json` 与 `signatures/manifest.sig.json`，它的清单签名在**被核验容器的验证上下文**里核验（所给 keyset 加上该容器自己的密钥记录，因此只经由 owner 受信的设备密钥也能接上），它的清单摘要必须等于该容器的 `previous_manifest.digest`。上一份容器的其余内容一概不核验，报告用 `L_PREVIOUS_CONTENT_UNVERIFIED` 如实说明；要核验上一份容器本身，就把它当作目标单独跑一遍。`--keys`、`--tsa-trust` 与 `--previous` 路径都是运营者给的输入：读不出或解析不了，是用法错误（退出码 `2`，不出报告）。

每次运行只向 stdout 输出一份确定性的 JSON 报告（无颜色、无进度输出）；用法与 I/O 错误只写入 stderr。退出码：`0` 表示有效（`weave.erased` 占位记录的结论为 `erased` 也算成功，或所有向量用例吻合），`1` 表示无效、不可核验或向量不吻合，`2` 表示用法或 I/O 错误，`3` 表示仅供测试的跳过检查钩子（`--test-hooks`，绝不用于生产）至少关掉了一项检查。结论分为 `valid`、`invalid`、`unverifiable` 与 `erased`；当某项检查无法完成时（例如未知公钥、缺少时间戳信任锚），如实报告 `unverifiable`，绝不当作 `valid`。核验器不联网，输出不使用墙钟、区域设置、时区或当前目录。

L2 时间戳只在通过 `--tsa-trust` 提供信任锚时才验证。没有信任锚时，时间戳报告为 `present-unverified`，容器报告为 `unverifiable`。容器的 `level_verified` 恒为 `"L0"`（L1/L2 的内部哈希链无法离线复核）；L2 只有在整条时间戳链通过所提供信任锚验证时才报告 `anchor_verified: true`。`vectors/keys/tsa/` 下的 TSA 密钥与证书是公开测试材料，测试向量之外绝不要信任它们。

## 运行各闸门

在仓库根目录、已激活虚拟环境并安装 `reuse`（`python -m pip install reuse==5.0.2`）后运行：

```bash
python tools/make_keys.py --check
python tools/gen_vectors.py --check
python tools/gen_vectors_extra.py --check
python tools/gen_index.py --check
python -m pytest verifiers/python/tests -q
hyphaweave-verify vectors vectors
( cd vectors/frozen/v1.0 && sha256sum -c --strict SHA256SUMS )
python tools/check_frozen.py
hyphaweave-verify vectors vectors/frozen/v1.0 --spec-version 1.0
python tools/check_schemas.py
python tools/check_external.py
python tools/anti_verification.py
python tools/byte_flip_gate.py
python tools/crash_fuzz.py
python tools/check_spec_examples.py
reuse lint
```

这些是第 1 版的 Python 闸门。[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 也运行它们，另有资产清单、密钥扫描与第 2 版草案的闸门；完整清单见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。`check_spec_examples.py` 之前的三道闸门会开并行 worker；机器上同时还有别的负载时，给它们各加 `--jobs 2`（见 [`tools/README.md`](tools/README.md)）。本 README 不声称某一次闸门运行已经通过；请在你的检出上运行这些命令自行核对。仓库里唯一记录过的闸门数字是修订 1 快照的那一份，在 [`CHANGELOG.md`](CHANGELOG.md) 的「Verifying this snapshot」一节。

如果要在不信任任何实现的前提下手工核验一个容器，请按 [`spec/offline-verification.md`](spec/offline-verification.md) 操作：它只用 `sha256sum`、`openssl` 与一个 JSON 查看器，并用 `vectors/` 里的一个 L0 容器实例完整走一遍。

## 非目标

Hyphaweave 刻意**不**做以下事情：

- **不是身份提供方。** 它不判断谁是真人，不签发凭证，不做登录。密钥标识就是公钥指纹；DID 与网址只是提示。
- **不是区块链，也不做透明日志。** 时间锚用 RFC 3161 时间戳，一条记录可以同时带多家时间戳服务的结果。
- **不是同步服务，也不是网络。** 核验器离线运行；计划中的传输件只搬运文件，不提供服务器、中继网络或发现机制。
- **不统一存储。** 各项目内部照旧。
- **不证明事实为真。** 签名只证明哪把密钥签了哪些字节、字节未被改动。
- **不保证全网删除。** 擦除约束的是导出物与引用；已经传播出去的副本不承诺能删干净。
- **不给 agent 开例外通道。** 标签的最严传递与 `local-only` 拒绝导出，对 agent 同样有效。

更长的非规范性说明见 [`docs/positioning.md`](docs/positioning.md)。

## 许可

- 代码、JSON Schema 与一致性测试向量：**Apache-2.0**。
- 规范与文档文字：**CC-BY-4.0**。
- 品牌资产（`assets/`）：项目 logo 保留，标识为 `LicenseRef-Inceptless-Brand`；可用于指代本项目，但不得暗示官方地位或背书。
- `vectors/external/` 下的外部测试数据沿用其上游来源的许可，并记录在数据旁边。

完整许可分层与官方许可证原文的 SHA-256 见 [`LICENSING.md`](LICENSING.md)。贡献前须接受 Inceptless 贡献者许可协议（CLA v1.0，已于 2026-11-10 生效，决定 #27/#28）；仓库现在是公开的，但只有在 CLA 签署检查对本仓库生效之后才接受外部贡献。详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 安全与联系

安全报告及一切联系：**support@inceptless.com** —— 这是本仓库唯一使用的联系方式。请先读 [`SECURITY.md`](SECURITY.md)：`vectors/keys/` 下的测试密钥是故意公开的测试材料，不是泄露的密钥；签名也不证明被签署的主张为真。

仓库现在是公开的；安全报告仍只发到 support@inceptless.com，而不要发到公开 issue（见 [`SECURITY.md`](SECURITY.md)）。
