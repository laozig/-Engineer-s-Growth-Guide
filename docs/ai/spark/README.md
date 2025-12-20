# Apache Spark 教程

本教程提供了 Apache Spark 的全面学习资料，包括核心概念、实践示例和最佳实践。

## 目录结构

### 1. Spark Core
- [基础概念](./core-concepts.md)
- 示例教程
  - [词频统计示例](./examples/core/word-count.md)
  - [RDD 转换操作](./examples/core/rdd-transformations.md)

### 2. Spark SQL
- [SQL 基础](./spark-sql.md)
- 示例教程
  - [DataFrame 操作](./examples/sql/dataframe-operations.md)

### 3. Spark Streaming
- [流处理基础](./streaming.md)
- 示例教程
  - [结构化流处理](./examples/streaming/structured-streaming.md)

### 4. MLlib
- [机器学习库](./mllib.md)
- 示例教程
  - [客户流失预测](./examples/customer-churn.md)
  - [图像分类](./examples/image-classification.md)

### 5. GraphX
- [图计算引擎](./graphx.md)
- 示例教程
  - [社交网络分析](./examples/social-network.md)
  - [知识图谱](./examples/knowledge-graph.md)

### 6. 部署与运维
- [部署指南](./deployment.md)
- [性能调优](./performance-tuning.md)

### 7. 综合示例
- [日志分析](./examples/log-analysis.md)
- [电商数据分析](./examples/ecommerce-analysis.md)
- [文本处理](./examples/text-processing.md)
- [实时监控](./examples/realtime-monitoring.md)
- [实时推荐](./examples/realtime-recommendation.md)

## 快速入门

1. Spark Core 入门
```scala
// 创建 SparkContext
val conf = new SparkConf().setAppName("Quick Start")
val sc = new SparkContext(conf)

// 基本 RDD 操作
val data = sc.textFile("data.txt")
val counts = data
  .flatMap(line => line.split(" "))
  .map(word => (word, 1))
  .reduceByKey(_ + _)
```

2. Spark SQL 入门
```scala
// 创建 SparkSession
val spark = SparkSession.builder()
  .appName("Quick Start")
  .getOrCreate()

// DataFrame 操作
val df = spark.read.json("data.json")
df.select("name", "age").show()
```

3. Structured Streaming 入门
```scala
// 创建流式 DataFrame
val streaming = spark.readStream
  .format("kafka")
  .option("kafka.bootstrap.servers", "host:port")
  .option("subscribe", "topic")
  .load()

// 处理流数据
val query = streaming.writeStream
  .outputMode("append")
  .format("console")
  .start()
```

## 学习路径建议

1. 新手入门
   - 从 [Spark Core 基础概念](./core-concepts.md) 开始
   - 实践 [词频统计示例](./examples/core/word-count.md)
   - 学习 [DataFrame 操作](./examples/sql/dataframe-operations.md)

2. 进阶学习
   - 深入理解 [RDD 转换操作](./examples/core/rdd-transformations.md)
   - 掌握 [结构化流处理](./examples/streaming/structured-streaming.md)
   - 研究 [性能调优](./performance-tuning.md)

3. 实战提升
   - 实现 [实时监控](./examples/realtime-monitoring.md)
   - 开发 [电商数据分析](./examples/ecommerce-analysis.md)
   - 构建 [实时推荐系统](./examples/realtime-recommendation.md)

## 参考资源

- [官方文档](https://spark.apache.org/docs/latest/)
- [Spark 编程指南](https://spark.apache.org/docs/latest/programming-guide.html)
- [Spark SQL 指南](https://spark.apache.org/docs/latest/sql-programming-guide.html)
- [Structured Streaming 编程指南](https://spark.apache.org/docs/latest/structured-streaming-programming-guide.html) 