<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN TypeScript SDK

[English](README.md) | [简体中文](README.zh-CN.md)

`@openagenet/oan-sdk-ts`是OpenAgenet（OAN）的TypeScript开发工具包，为应用、Skill、浏览器和开发工具提供类型化的资源注册、语义发现、DID、VC/VP、治理查询、凭证生命周期和调用前验证能力。

该SDK是JavaScript和TypeScript应用接入OAN协议的主要入口。它把线协议转换成类型化客户端和可组合函数，使浏览器应用、后端服务、CLI、Skill和测试工具无需重复实现JSON规范化、DID连续性、资源包绑定、VC/VP、治理状态和凭证生命周期规则。

SDK同时提供无状态协议函数、可选的本地身份存储和HTTP客户端。应用可以按需组合：生成资源草稿，注入密钥提供者签名，向指定注册节点提交，通过指定发现节点查询，核验返回证据，可视化凭证，或者把状态化身份工作交给身份运行时。

该包既适用于OAN官方网络，也适用于独立运营的兼容网络。端点选择是显式的，私钥由调用方掌握，协议结果保留必要证据，最终产品和业务判断仍由应用完成。

```powershell
npm install @openagenet/oan-sdk-ts
```

## 当前能力

- 注册、根、CDN、发现和信任索引器客户端；
- `did:oan`创建、连续性检查和DID文档校验；
- 四类OAN资源草稿、身份和注册材料；
- 控制方授权和Node.js本地身份存储；
- 符合W3C数据模型的VC颁发、状态、吊销、重发和校验；
- VP请求、创建、校验、策略和委托链；
- Ed25519、SM2和ML-DSA-44数据完整性证明；
- 基础设施授权和VP节点接入协议；
- 治理及历史信任状态查询；
- 中英文VC/VP视图模型及HTML、SVG和PNG输出。

注册工具链覆盖完整的客户端准备过程：创建或加载身份，生成适合资源类型的DID文档，规范化元数据，计算资源包和证明摘要，绑定可选控制方授权，并产生注册节点所需的签名提交。草稿辅助函数保留人工审查空间，最终化函数则在网络写入前强制执行当前线协议。

发现工具链支持精确DID解析、结构化和语义查询、查询解释、状态读取、版本检查和生命周期轮询。验证函数检查DID、资源和资源包绑定，并生成简洁信任摘要，不会把语义得分或HTTP成功直接解释为可信结论。

身份工具链实现当前W3C VC/VP结构和OAN数据完整性套件，可以颁发与验证凭证，创建和判断VP请求，选择完整凭证，生成和核验持有者证明，执行AND/`oneOf`条件，检查委托元数据，并把VP绑定到受众、用途、操作、会话和请求摘要。

治理和生命周期函数覆盖基础设施授权、节点接入证明、当前与历史信任查询、注册凭证状态、吊销发布、重新颁发和有界轮询。它们与Rust公共协议库使用同一契约，通过跨语言夹具在部署前发现规范化和签名不兼容。

可视化包接收原始VC或VP JSON，输出规范化视图模型以及HTML、SVG或PNG。它识别OAN凭证类型，支持中英文属性名，省略未提供字段，并且不获取、修改、签名或验证输入对象。

## 软件包组成

- `protocol-types`：DID文档、资源包、根证明和发现响应类型；
- `client-ts`：注册、根、CDN、发现及生命周期HTTP客户端；
- `sdk-ts`：DID、身份、签名、资源包、VC/VP和注册材料辅助函数；
- `governance-ts`：信任索引和凭证吊销协议接口；
- `vc-vp-visualizer`：无状态VC/VP可视化。

## 常见用法

SDK适用于后端服务、浏览器门户、命令行工具和社区Skill。典型流程是创建`OanClient`，配置官方或自建拓扑，生成并签署注册材料，提交资源，然后查询发现结果和信任证据。

资源草稿辅助函数包括：

- `createAgentServiceDraft`；
- `createSkillDraft`；
- `createMcpServerDraft`；
- `createToolApiDraft`。

草稿不是完整注册请求。提交前仍需完成摘要、资源证明及必要的控制方授权。希望使用完整引导流程时，可使用`oan-community-skill`。

## 官方端点

SDK默认提供OAN官网及注册、发现、根节点、CDN和信任索引服务地址，也允许调用方为自建网络分别配置端点。浏览器可通过<https://www.openagenet.xyz>的同源网关访问公开工作流。

## 导入路径

- `@openagenet/oan-sdk-ts`：核心SDK；
- `@openagenet/oan-sdk-ts/client`：HTTP客户端；
- `@openagenet/oan-sdk-ts/governance`：治理辅助；
- `@openagenet/oan-sdk-ts/protocol-types`：协议类型；
- `@openagenet/oan-sdk-ts/identity-store-node`：Node.js身份存储；
- `@openagenet/oan-sdk-ts/vc-vp-visualizer`：VC/VP可视化。

## VC/VP

SDK提供完整凭证VP的创建和校验、AND/`oneOf`需求判断、请求绑定、策略元数据及委托链检查。生产签名通过受信任Signer或身份运行时完成，SDK不充当集中式凭证钱包。当前VP不提供选择性披露。

密码套件选择是显式的。增加ML-DSA-44不会改变已有Ed25519或SM2身份与凭证。

## VC/VP可视化

```ts
import {
  createVcVpViewModel,
  renderVcVpHtml,
  renderVcVpSvg,
  svgToPng,
} from "@openagenet/oan-sdk-ts/vc-vp-visualizer";

const result = createVcVpViewModel(rawCredential, {
  locale: "zh-CN",
  showRawJson: true,
});

if (result.ok) {
  const html = renderVcVpHtml(result.value);
  const svg = renderVcVpSvg(result.value);
  const png = await svgToPng(svg);
}
```

可视化模块只处理输入数据，不获取、存储、签名或验证凭证。

## 开发与测试

```powershell
npm ci
npm run typecheck
npm run test:ci
npm run build
```

完整集成测试还会使用兄弟仓`oan-protocol-common`的跨语言向量和配置的OAN节点身份夹具：

```powershell
npm test
```

## 许可证

本SDK采用`Apache-2.0`许可证。
