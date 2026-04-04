# SwiftUI 与 UIKit 集成

在实际项目中，SwiftUI 与 UIKit 往往需要长期共存。本主题关注如何在已有 UIKit 工程中逐步引入 SwiftUI 视图。

## 常见场景

- 在 UIKit 页面中嵌入 SwiftUI 组件
- 使用 `UIHostingController` 承载 SwiftUI 页面
- 将新页面优先用 SwiftUI 开发，旧模块继续保留 UIKit

## 关键技术

- `UIHostingController`
- `UIViewRepresentable`
- `UIViewControllerRepresentable`
- 双向数据通信与状态同步

## 实践建议

- 优先从独立组件或新页面切入混合开发。
- 让状态边界清晰，避免 UIKit 与 SwiftUI 重复管理同一份状态。
- 对导航、生命周期和主题系统做统一抽象。

## 延伸阅读

- [SwiftUI 基础](swiftui-basics.md)
- [UIKit 基础](uikit-basics.md)
- [SwiftUI 进阶](swiftui-advanced.md)
