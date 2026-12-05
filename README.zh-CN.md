<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN TypeScript SDK

[English](README.md) | [简体中文](README.zh-CN.md)

`@openagenet/oan-sdk-ts`是OpenAgenet（OAN）的TypeScript开发工具包，为应用、Skill、浏览器和开发工具提供类型化的资源注册、语义发现、DID、VC/VP、治理查询、凭证生命周期和调用前验证能力。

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
