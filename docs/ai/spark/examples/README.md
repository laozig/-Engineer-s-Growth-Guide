# Spark示例项目

本目录包含了一系列Spark应用示例，帮助开发者快速上手和理解Spark的各个功能模块。

## 示例列表

### 批处理应用

1. [日志分析](./log-analysis.md)
   - 使用Spark SQL分析Web服务器日志
   - 计算PV、UV、访问路径等指标
   - 生成报表和可视化

2. [电商数据分析](./ecommerce-analysis.md)
   - 订单数据处理
   - 用户行为分析
   - 商品推荐系统

3. [文本处理](./text-processing.md)
   - 文本分类
   - 关键词提取
   - 情感分析

### 流处理应用

1. [实时监控](./realtime-monitoring.md)
   - 系统指标监控
   - 异常检测
   - 告警系统

2. [实时推荐](./realtime-recommendation.md)
   - 用户行为跟踪
   - 实时特征更新
   - 个性化推荐

### 机器学习应用

1. [客户流失预测](./customer-churn.md)
   - 特征工程
   - 模型训练
   - 预测服务

2. [图像分类](./image-classification.md)
   - 图像预处理
   - 深度学习模型
   - 批量预测

### 图计算应用

1. [社交网络分析](./social-network.md)
   - 用户关系图
   - 社区发现
   - 影响力分析

2. [知识图谱](./knowledge-graph.md)
   - 实体关系提取
   - 图谱构建
   - 关系推理

## 运行环境

### 环境要求

- Java 8+
- Scala 2.12+
- Python 3.7+
- Spark 3.0+

### 依赖管理

```xml
<!-- Maven依赖 -->
<dependencies>
    <dependency>
        <groupId>org.apache.spark</groupId>
        <artifactId>spark-sql_2.12</artifactId>
        <version>3.0.0</version>
    </dependency>
    <dependency>
        <groupId>org.apache.spark</groupId>
        <artifactId>spark-streaming_2.12</artifactId>
        <version>3.0.0</version>
    </dependency>
    <dependency>
        <groupId>org.apache.spark</groupId>
        <artifactId>spark-mllib_2.12</artifactId>
        <version>3.0.0</version>
    </dependency>
</dependencies>
```

### 配置说明

```properties
# spark-defaults.conf
spark.master                     local[*]
spark.executor.memory           2g
spark.driver.memory            1g
spark.sql.shuffle.partitions   10
```

## 项目结构

```
examples/
├── batch/
│   ├── log-analysis/
│   ├── ecommerce-analysis/
│   └── text-processing/
├── streaming/
│   ├── realtime-monitoring/
│   └── realtime-recommendation/
├── ml/
│   ├── customer-churn/
│   └── image-classification/
└── graph/
    ├── social-network/
    └── knowledge-graph/
```

## 使用说明

### 编译构建

```bash
# Maven构建
mvn clean package

# SBT构建
sbt clean assembly
```

### 运行示例

```bash
# 提交应用
spark-submit \
  --class com.example.LogAnalysis \
  --master local[*] \
  target/spark-examples-1.0.jar
```

### 开发流程

1. 克隆项目
```bash
git clone https://github.com/example/spark-examples.git
cd spark-examples
```

2. 选择示例
```bash
cd batch/log-analysis
```

3. 修改配置
```bash
vim src/main/resources/application.conf
```

4. 运行测试
```bash
mvn test
```

5. 构建部署
```bash
mvn package
spark-submit target/log-analysis-1.0.jar
```

## 最佳实践

### 开发建议

1. **代码组织**
   - 模块化设计
   - 清晰的包结构
   - 统一的代码风格

2. **测试策略**
   - 单元测试
   - 集成测试
   - 性能测试

3. **部署考虑**
   - 环境配置
   - 资源规划
   - 监控方案

### 常见问题

1. **内存问题**
   - 合理设置内存
   - 避免数据倾斜
   - 监控GC

2. **性能问题**
   - 优化并行度
   - 缓存策略
   - 数据本地性

## 贡献指南

欢迎贡献新的示例或改进现有示例。请遵循以下步骤：

1. Fork项目
2. 创建特性分支
3. 提交变更
4. 发起Pull Request

## 参考资源

- [Spark官方示例](https://spark.apache.org/examples.html)
- [Spark编程指南](https://spark.apache.org/docs/latest/programming-guide.html)
- [Spark MLlib指南](https://spark.apache.org/docs/latest/ml-guide.html) 