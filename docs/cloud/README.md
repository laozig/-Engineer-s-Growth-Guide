# 云计算与架构

本目录聚合了公有云平台、云原生架构、DevOps、微服务、无服务器与迁移相关文档，适合作为整套云计算知识体系的导航入口。

## 目录导航

### 公有云平台

- [AWS 云服务指南](aws/README.md) - AWS 核心服务、架构实践、迁移与认证准备
- [Microsoft Azure 服务与解决方案](azure/README.md) - Azure 核心服务、解决方案架构与最佳实践

### 云原生与架构专题

- [微服务架构](microservices/README.md) - 服务拆分、通信模式、数据管理、安全与可观测性
- [无服务器架构](serverless/README.md) - Serverless 设计原则、实现方案与运维实践
- [DevOps 实践指南](devops/README.md) - 持续集成、持续部署、自动化与团队协作

### 扩展专题

- [迁移策略](migration/strategies.md) - 上云迁移的常见方法与评估方式
- [大规模迁移](migration/large-scale.md) - 企业级迁移规划、批次拆分与治理
- [应用现代化](migration/modernization.md) - 遗留系统重构与云原生改造
- [认证路径](certification/path.md) - 云平台学习与认证路线总览

### 场景案例

- [内容管理系统案例](case-studies/cms.md)
- [数据分析平台案例](case-studies/data-analytics.md)
- [IoT 后端案例](case-studies/iot-backend.md)
- [移动应用后端案例](case-studies/mobile-backend.md)

## 推荐学习路径

1. 先阅读 AWS 或 Azure 任一平台总览，建立云平台基础认知。
2. 再学习微服务、无服务器与 DevOps 三类架构专题。
3. 然后结合迁移与现代化内容理解企业落地路径。
4. 最后通过案例与认证路线，补齐实践与进阶方向。

## 维护说明

如果新增云平台子目录或专题目录，建议同步更新本导航页与根目录 `README.md`，并在提交前运行 `npm run validate:links` 检查文档链接。