# Firebase 集成指南

Firebase 为 iOS 应用提供了认证、数据库、存储、推送和分析等一整套后端基础设施能力，适合快速构建 MVP 与中小型移动应用。

## 常见集成模块

- Firebase Authentication
- Cloud Firestore / Realtime Database
- Firebase Storage
- Firebase Cloud Messaging
- Firebase Analytics

## 集成步骤概览

1. 在 Firebase 控制台创建项目。
2. 下载并接入 `GoogleService-Info.plist`。
3. 通过 Swift Package Manager 或 CocoaPods 安装 SDK。
4. 在 `AppDelegate` 或应用入口初始化 Firebase。

## 使用建议

- 按业务需要引入模块，避免过度集成。
- 为认证、数据库和存储访问配置清晰的安全规则。
- 生产环境中关注离线缓存、费用与配额管理。

## 延伸阅读

- [URLSession](urlsession.md)
- [RESTful API 实践](restful-apis.md)
- [Combine 框架](../async/combine.md)
