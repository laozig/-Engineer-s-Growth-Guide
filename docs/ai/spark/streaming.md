# Spark Streaming

本文档详细介绍Spark Streaming的核心概念、架构设计和使用方法，帮助开发者构建实时数据处理应用。

## 概述

Spark Streaming是Apache Spark的实时数据处理模块，支持高吞吐量、容错的流式数据处理。

### 架构特点

1. **微批处理**
   - 将流数据分割成小批次
   - 复用Spark批处理能力
   - 保证exactly-once语义

2. **结构化流处理**
   - 统一批处理和流处理API
   - 端到端的一致性保证
   - 增量查询处理

3. **容错性**
   - 自动故障恢复
   - 检查点机制
   - 状态管理

## DStream API

### 创建DStream

```scala
// 从Socket创建
val lines = ssc.socketTextStream("localhost", 9999)

// 从Kafka创建
val kafkaParams = Map[String, Object](
  "bootstrap.servers" -> "localhost:9092",
  "key.deserializer" -> classOf[StringDeserializer],
  "value.deserializer" -> classOf[StringDeserializer],
  "group.id" -> "group1"
)

val topics = Array("topic1")
val stream = KafkaUtils.createDirectStream[String, String](
  ssc,
  LocationStrategies.PreferConsistent,
  ConsumerStrategies.Subscribe[String, String](topics, kafkaParams)
)
```

### 基本转换

```scala
// 单词计数示例
val words = lines.flatMap(_.split(" "))
val pairs = words.map(word => (word, 1))
val wordCounts = pairs.reduceByKey(_ + _)

// 窗口操作
val windowedCounts = pairs.reduceByKeyAndWindow(
  (x: Int, y: Int) => x + y,    // 归约函数
  Seconds(30),                   // 窗口长度
  Seconds(10)                    // 滑动间隔
)
```

### 输出操作

```scala
// 打印结果
wordCounts.print()

// 保存到文件
wordCounts.saveAsTextFiles("prefix", "suffix")

// 写入数据库
wordCounts.foreachRDD { rdd =>
  rdd.foreachPartition { partition =>
    // 建立数据库连接
    val connection = createConnection()
    partition.foreach { record =>
      // 写入数据
      connection.send(record)
    }
    // 关闭连接
    connection.close()
  }
}
```

## 结构化流处理

### 创建流查询

```scala
// 读取流数据
val streamingDF = spark.readStream
  .format("kafka")
  .option("kafka.bootstrap.servers", "localhost:9092")
  .option("subscribe", "topic1")
  .load()

// 处理数据
val wordCounts = streamingDF
  .select(explode(split($"value", " ")).alias("word"))
  .groupBy("word")
  .count()

// 输出结果
val query = wordCounts.writeStream
  .outputMode("complete")
  .format("console")
  .start()

query.awaitTermination()
```

### 输出模式

1. **Append Mode**
```scala
// 仅输出新增的结果
.outputMode("append")
```

2. **Complete Mode**
```scala
// 输出完整的结果表
.outputMode("complete")
```

3. **Update Mode**
```scala
// 仅输出更新的结果
.outputMode("update")
```

### 窗口操作

```scala
import spark.implicits._

val windowedCounts = streamingDF
  .groupBy(
    window($"timestamp", "10 minutes", "5 minutes"),
    $"word"
  )
  .count()
```

## 状态管理

### 检查点

```scala
// 设置检查点目录
spark.conf.set("spark.sql.streaming.checkpointLocation", 
  "path/to/checkpoint/dir")

// 在查询中使用
val query = wordCounts.writeStream
  .option("checkpointLocation", "path/to/checkpoint/dir")
  .format("console")
  .start()
```

### 状态存储

```scala
// 使用mapGroupsWithState
val query = df
  .groupByKey(_.id)
  .mapGroupsWithState(GroupStateTimeout.ProcessingTimeTimeout) {
    case (key, values, state) =>
      // 更新状态逻辑
  }
```

## 容错与监控

### 故障恢复

1. **Driver故障恢复**
   - 使用检查点
   - 保存元数据
   - 重放数据源

2. **Executor故障恢复**
   - 自动重启任务
   - 状态恢复
   - 数据重处理

### 监控指标

```scala
// 进度监控
query.lastProgress

// 状态指标
query.status

// 异常处理
query.exception
```

## 性能优化

### 批处理间隔

```scala
// 设置触发间隔
.trigger(Trigger.ProcessingTime("10 seconds"))

// 一次性触发
.trigger(Trigger.Once())

// 持续触发
.trigger(Trigger.Continuous("1 second"))
```

### 并行度调优

```scala
// 设置分区数
df.repartition(10)

// 设置shuffle分区
spark.conf.set("spark.sql.shuffle.partitions", "200")
```

### 内存配置

```scala
// 执行内存
spark.conf.set("spark.memory.fraction", "0.8")

// 存储内存
spark.conf.set("spark.memory.storageFraction", "0.3")
```

## 集成示例

### Kafka集成

```scala
// 读取Kafka数据
val df = spark
  .readStream
  .format("kafka")
  .option("kafka.bootstrap.servers", "host1:port1,host2:port2")
  .option("subscribe", "topic1")
  .load()

// 写入Kafka
val query = df
  .writeStream
  .format("kafka")
  .option("kafka.bootstrap.servers", "host1:port1")
  .option("topic", "topic2")
  .start()
```

### Delta Lake集成

```scala
// 读取Delta表
val df = spark
  .readStream
  .format("delta")
  .load("/path/to/delta/table")

// 写入Delta表
val query = df
  .writeStream
  .format("delta")
  .outputMode("append")
  .option("checkpointLocation", "/path/to/checkpoint")
  .start("/path/to/delta/table")
```

## 最佳实践

1. **设计考虑**
   - 合理的批处理间隔
   - 适当的并行度
   - 可靠的检查点机制

2. **性能优化**
   - 数据倾斜处理
   - 内存管理
   - 资源配置

3. **运维建议**
   - 监控指标收集
   - 日志管理
   - 故障恢复策略

## 参考资源

- [Structured Streaming指南](https://spark.apache.org/docs/latest/structured-streaming-programming-guide.html)
- [Spark Streaming指南](https://spark.apache.org/docs/latest/streaming-programming-guide.html)
- [Delta Lake文档](https://docs.delta.io/latest/delta-streaming.html) 