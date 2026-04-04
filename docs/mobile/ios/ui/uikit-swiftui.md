# UIKit 与 SwiftUI 混合开发

本主题从工程演进视角介绍 UIKit 与 SwiftUI 的混合开发策略，适合已有 UIKit 项目逐步迁移到 SwiftUI 的场景。

## 迁移思路

- 先组件化，再逐步替换页面
- 优先改造新增功能而非重写旧模块
- 保持路由、主题、网络层与状态层稳定

## 常见问题

- SwiftUI 状态与 UIKit 生命周期差异
- 列表滚动、导航栈与手势行为兼容
- 混合工程中的依赖注入与环境传递

## 推荐策略

1. 将 UIKit 保留为宿主容器。
2. 将高复用 UI 逐步迁移为 SwiftUI 组件。
3. 对共享状态和服务做统一封装。

## 延伸阅读

- [SwiftUI 与 UIKit 集成](swiftui-uikit.md)
- [SwiftUI 基础](swiftui-basics.md)
- [UIKit 基础](uikit-basics.md)
