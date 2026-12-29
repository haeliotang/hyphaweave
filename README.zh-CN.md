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

Hyphaweave 定义 `weave-record/2`：一种在相互独立的项目之间交换与引用记录的格式。记录导出为同一套公共格式，收下时原样保存；引用一条记录时，写明它的来源、id 与摘要。每个项目的内部存储仍归它自己。本仓库包含规范、JSON Schema、测试用例和两个离线核验器。

## 状态

- **格式 2.0 版已采纳（2026-12-29），2.0.0 尚未发布。** 发布之前，正文仍可能更正。
- **只经过 AI 审查。** 设计、两个核验器和各轮审查都由 AI 完成，没有独立的密码学评审或审计；所用的库也都不声称通过 FIPS 验证。请先读[残余风险](security/RESIDUAL-RISKS.md)。
- **还没有写入工具。** 本仓库只做核验，不为真实用途生成密钥或记录。
- **`weave-record/1` 已退役。** 它的设计有三个评级为高的弱点（[S-01](security/advisories/S-01-advisory-DRAFT.md)、[S-19](security/advisories/S-19-advisory-DRAFT.md)、[S-20](security/advisories/S-20-advisory-DRAFT.md)），1.0.0 至 1.0.2 各发布版都受影响。现在的核验器拒绝第 1 版文件。正文、测试用例和历史在 [`archive/v1/`](archive/v1/README.md)。

## 第 2 版保护什么

| | |
|---|---|
| 签名 | 普通签名同时用 ML-DSA-65 与 Ed25519（RFC 10073），两个都必须验证通过 |
| 密钥丢失或被盗 | 身份不随密钥消失：可以轮换，也可以用离线保存的哈希类密钥（SLH-DSA）恢复 |
| 时间戳 | 覆盖签名，而不只是内容，所以旧时间戳不能给后来做出的签名作证 |
| 信任 | 由本地策略文件写明接受哪些算法、身份和时间戳机构；容器不能自带策略 |
| 未知算法 | 一律拒绝，不会忽略 |

有效的签名只说明哪把密钥签了哪些字节，不说明内容为真，也不说明某人是谁；内容不加密。如果有人扣下一条撤销记录不给你，离线核验器看不出来。

## 仓库内容

| 路径 | 内容 |
| --- | --- |
| [`spec/weave-record-2.md`](spec/weave-record-2.md) | 规范正文 |
| [`spec/error-codes-2.md`](spec/error-codes-2.md) | 报告里的错误码、通知与局限 |
| [`schemas/`](schemas/) | JSON Schema |
| [`vectors-v2/`](vectors-v2/) | 662 条测试用例（使用公开的测试密钥）与第三方已知答案测试 |
| [`verifiers/python/`](verifiers/python/)、[`verifiers/rust/`](verifiers/rust/) | 两个核验器 |
| [`tools/`](tools/) | 测试用例生成器、各项检查与闸门 |
| [`security/`](security/) | 架构、策略、清单、审计、威胁模型、残余风险、验证报告、安全公告（英文） |
| [`docs/`](docs/) | [定位](docs/positioning.md)与[设计决定](docs/adr/0001-cryptographic-agility-and-weave-record-2.md)（英文） |
| [`archive/v1/`](archive/v1/) | 已退役的第 1 版 |

## 使用核验器

需要 Python 3.11 或更新版本（在 3.12 上测试），运行时不联网。请从本仓库安装，PyPI 上没有。

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -c verifiers/python/constraints.txt -e "verifiers/python[dev]"
```

```bash
hyphaweave-verify record <file> --policy <file> [--context <dir>]
hyphaweave-verify container <dir|zip> --policy <file> [--context <dir>]
```

用一条测试用例试一下：

```bash
cd vectors-v2/container/directory
hyphaweave-verify container container --policy policy.json --context context
```

`--policy` 必须给出，它写明你信任什么（规范[第 6 节](spec/weave-record-2.md)）。`--context` 是一个目录，放其他相关记录，例如较新的身份事件和撤销。报告是标准输出上的一个 JSON 对象，在任何机器上都相同。退出码：`0` 表示 `valid` 或 `erased`，`1` 表示 `invalid` 或 `unverifiable`，`2` 表示用法错误或文件读不了。某项检查无法完成时，结论是 `unverifiable`，不会是 `valid`。

[Rust 核验器](verifiers/rust/README.md)的命令相同，报告也相同。

## 运行各闸门

命令见 [`CONTRIBUTING.md`](CONTRIBUTING.md)，[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 在 GitHub 上运行它们。实际跑过什么、结果如何，见[验证报告](security/VERIFICATION-REPORT.md)。

## 非目标

Hyphaweave 刻意**不**做以下事情：

- **不是身份提供方。** 它不判断谁是真人，不签发凭证，不做登录。身份是一个随机标识加一份密钥日志；它属于谁，由使用者自己判断。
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
- `vectors-v2/external/` 下的外部测试数据沿用其上游来源的许可，并记录在数据旁边。

完整许可分层与官方许可证原文的 SHA-256 见 [`LICENSING.md`](LICENSING.md)。贡献前须接受 Inceptless 贡献者许可协议（CLA v1.0，已于 2026-11-10 生效，决定 #27/#28）；仓库现在是公开的，但只有在 CLA 签署检查对本仓库生效之后才接受外部贡献。详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 安全与联系

安全报告及一切联系：**support@inceptless.com**，这是本仓库唯一使用的地址。安全问题请不要发到公开 issue，见 [`SECURITY.md`](SECURITY.md)。`vectors-v2/` 与 `archive/v1/vectors/` 里的私钥是公开的测试材料，不是泄露的密钥。
