# 应用架构

良好的应用架构可以帮助 Flutter 项目在功能增多后仍保持可维护、可测试和易扩展。

## 常见架构思路

### 分层架构

典型分层通常包括：

- 表现层：Widget、页面、路由
- 状态层：Provider、Bloc、Riverpod、Notifier
- 领域层：用例、业务规则、实体
- 数据层：Repository、API、数据库、本地缓存

### 常见模式

- **MVVM**：适合页面状态与展示逻辑分离
- **Clean Architecture**：适合中大型项目
- **Feature First**：按业务模块组织目录，降低耦合

## 推荐实践

- 使用 Repository 隔离网络与本地数据源
- 避免在 Widget 中直接编写复杂业务逻辑
- 将状态管理与页面展示分开设计
- 为关键业务流程保留测试入口

## 一个简化目录示例

```text
lib/
├── core/
├── features/
│   └── auth/
│       ├── data/
│       ├── domain/
│       └── presentation/
├── shared/
└── main.dart
```

## 延伸阅读

- [高级状态管理](advanced/advanced-state.md)
- [Flutter架构模式](advanced/architecture-patterns.md)
- [网络请求](networking.md)
- [数据持久化](data-persistence.md)
