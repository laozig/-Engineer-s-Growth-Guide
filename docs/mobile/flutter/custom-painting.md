# 自定义绘制

`CustomPaint` 和 `CustomPainter` 是 Flutter 中实现复杂图形绘制、动态图表、仪表盘和特殊视觉效果的核心能力。

## 适用场景

- 自定义图表与统计面板
- 粒子、路径、波浪等视觉特效
- 手势轨迹、签名板、画布类功能
- 无法通过基础 Widget 组合实现的图形界面

## 核心概念

### CustomPaint

`CustomPaint` 是承载绘制逻辑的 Widget，用于在组件树中嵌入自定义画布。

### CustomPainter

`CustomPainter` 负责真正的绘制实现，常见方法包括：

- `paint(Canvas canvas, Size size)`：执行绘制
- `shouldRepaint(CustomPainter oldDelegate)`：决定是否重绘

## 简单示例

```dart
class CirclePainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = Colors.blue
      ..style = PaintingStyle.fill;

    canvas.drawCircle(
      Offset(size.width / 2, size.height / 2),
      40,
      paint,
    );
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
```

```dart
CustomPaint(
  size: const Size(120, 120),
  painter: CirclePainter(),
)
```

## 实践建议

- 将绘制逻辑与业务状态分离，避免 `paint` 中出现复杂业务判断。
- 对频繁更新的画面，优先控制重绘范围与刷新频率。
- 复杂动画场景可配合 `AnimationController` 使用。

## 延伸阅读

- [动画效果](animations.md)
- [自定义Widget](advanced/custom-widgets.md)
- [Flutter引擎与渲染](advanced/engine-rendering.md)
