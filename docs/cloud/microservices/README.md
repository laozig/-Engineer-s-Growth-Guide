# 微服务架构

本目录围绕微服务架构的核心设计与落地实践展开，覆盖服务拆分、通信模式、数据管理、安全治理与可观测性建设。

## 文档目录

- [设计与实现](design-implementation.md) - 微服务拆分原则、边界划分与工程落地
- [通信模式](communication-patterns.md) - 同步/异步通信、API 网关、消息驱动等模式
- [数据管理](data-management.md) - 分库分表、数据一致性、Saga 与 CQRS 思路
- [安全](security.md) - 认证授权、服务间信任、API 安全与密钥管理
- [监控与可观测性](monitoring.md) - 日志、指标、链路追踪与告警体系

## 推荐学习顺序

1. 先学习[设计与实现](design-implementation.md)，理解为什么拆、怎么拆。
2. 再阅读[通信模式](communication-patterns.md)，建立服务交互方式认知。
3. 随后掌握[数据管理](data-management.md)，解决分布式一致性问题。
4. 最后补充[安全](security.md)与[监控与可观测性](monitoring.md)，完善生产实践能力。

## 适用场景

- 从单体架构向分布式架构演进
- 构建高可扩展、高自治的业务系统
- 建设云原生平台与服务治理体系

## 相关专题

- [云计算与架构目录](../README.md)
- [无服务器架构指南](../serverless/README.md)
- [DevOps实践指南](../devops/README.md)
