# iOS 用户认证最佳实践

认证模块通常决定应用的安全基线和用户体验质量。本主题聚焦 iOS 应用中常见的登录、令牌管理和会话安全实践。

## 核心内容

- 登录注册流程设计
- Token / Refresh Token 管理
- Keychain 安全存储
- 生物识别登录（Face ID / Touch ID）
- OAuth2 / JWT 的移动端接入要点

## 最佳实践

- 敏感凭证优先存入 Keychain
- 为令牌刷新和失效设计统一拦截机制
- 使用 HTTPS 与服务端签名校验
- 对登录态失效场景提供清晰的用户反馈

## 延伸阅读

- [URLSession](urlsession.md)
- [Alamofire](alamofire.md)
- [RESTful API 实践](restful-apis.md)
