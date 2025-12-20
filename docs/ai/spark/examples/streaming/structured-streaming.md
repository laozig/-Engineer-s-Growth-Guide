# Spark Structured Streaming 示例

本示例展示如何使用 Spark Structured Streaming 进行实时数据处理。

## 功能特点

- 实时数据接入
- 流处理转换
- 输出sink配置
- 状态管理

## 代码实现

### 1. 基础流处理

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.streaming.Trigger
import org.apache.spark.sql.functions._

object BasicStreaming {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Structured Streaming")
      .getOrCreate()
    
    import spark.implicits._
    
    try {
      // 读取流数据
      val inputDF = spark.readStream
        .format("kafka")
        .option("kafka.bootstrap.servers", "localhost:9092")
        .option("subscribe", "input-topic")
        .load()
      
      // 解析数据
      val valueDF = inputDF
        .selectExpr("CAST(value AS STRING)")
        .select(from_json($"value", schema).as("data"))
        .select("data.*")
      
      // 处理数据
      val resultDF = valueDF
        .groupBy($"category", window($"timestamp", "1 hour"))
        .agg(count("*").as("count"))
      
      // 输出结果
      val query = resultDF.writeStream
        .outputMode("complete")
        .format("console")
        .trigger(Trigger.ProcessingTime("1 minute"))
        .start()
      
      query.awaitTermination()
      
    } finally {
      spark.stop()
    }
  }
  
  // 定义数据模式
  val schema = StructType(Seq(
    StructField("id", StringType),
    StructField("category", StringType),
    StructField("value", DoubleType),
    StructField("timestamp", TimestampType)
  ))
}
```

### 2. 状态处理

```scala
object StatefulProcessing {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Stateful Processing")
      .getOrCreate()
    
    import spark.implicits._
    
    try {
      // 读取流数据
      val inputDF = spark.readStream
        .format("rate")  // 使用rate source用于测试
        .option("rowsPerSecond", 100)
        .load()
      
      // 定义更新状态函数
      val updateState = (key: String, value: Option[Double], state: GroupState[Double]) => {
        val sum = value.getOrElse(0.0) + (if (state.exists) state.get else 0.0)
        state.update(sum)
        (key, sum)
      }
      
      // 应用状态处理
      val stateDF = inputDF
        .groupByKey(row => row.getString(0))
        .mapGroupsWithState(GroupStateTimeout.NoTimeout())(updateState)
      
      // 输出结果
      val query = stateDF.writeStream
        .outputMode("update")
        .format("console")
        .start()
      
      query.awaitTermination()
      
    } finally {
      spark.stop()
    }
  }
}
```

### 3. 窗口操作

```scala
object WindowOperations {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Window Operations")
      .getOrCreate()
    
    import spark.implicits._
    
    try {
      // 读取流数据
      val inputDF = spark.readStream
        .format("kafka")
        .option("kafka.bootstrap.servers", "localhost:9092")
        .option("subscribe", "events")
        .load()
      
      // 解析事件时间
      val eventsDF = inputDF
        .select(
          from_json($"value".cast("string"), schema).as("event")
        )
        .select("event.*")
        .withWatermark("timestamp", "10 minutes")
      
      // 滑动窗口
      val slidingWindowDF = eventsDF
        .groupBy(
          window($"timestamp", "1 hour", "15 minutes"),
          $"category"
        )
        .agg(
          count("*").as("event_count"),
          avg("value").as("avg_value")
        )
      
      // 翻转窗口
      val tumblingWindowDF = eventsDF
        .groupBy(
          window($"timestamp", "1 hour"),
          $"category"
        )
        .agg(
          count("*").as("event_count"),
          collect_list("value").as("values")
        )
      
      // 会话窗口
      val sessionWindowDF = eventsDF
        .groupBy(
          session_window($"timestamp", "5 minutes"),
          $"userId"
        )
        .agg(
          count("*").as("event_count"),
          array_distinct(collect_list("category")).as("categories")
        )
      
    } finally {
      spark.stop()
    }
  }
}
```

### 4. 输出配置

```scala
object OutputConfiguration {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Output Configuration")
      .getOrCreate()
    
    try {
      val processedDF = // 流处理逻辑
      
      // 输出到控制台
      val consoleQuery = processedDF.writeStream
        .outputMode("complete")
        .format("console")
        .option("truncate", false)
        .start()
      
      // 输出到Kafka
      val kafkaQuery = processedDF.writeStream
        .outputMode("append")
        .format("kafka")
        .option("kafka.bootstrap.servers", "localhost:9092")
        .option("topic", "output-topic")
        .option("checkpointLocation", "path/to/checkpoint")
        .start()
      
      // 输出到文件
      val fileQuery = processedDF.writeStream
        .outputMode("append")
        .format("parquet")
        .option("path", "output/path")
        .option("checkpointLocation", "path/to/checkpoint")
        .partitionBy("date")
        .start()
      
      // 自定义Sink
      val customQuery = processedDF.writeStream
        .foreachBatch { (batchDF: DataFrame, batchId: Long) =>
          // 批处理逻辑
          batchDF.persist()
          
          // 保存到数据库
          batchDF.write
            .format("jdbc")
            .option("url", "jdbc:postgresql://localhost:5432/mydb")
            .option("dbtable", "events")
            .mode("append")
            .save()
          
          // 发送告警
          val alerts = batchDF.filter($"value" > threshold)
          sendAlerts(alerts)
          
          batchDF.unpersist()
        }
        .start()
      
      // 等待所有查询完成
      spark.streams.awaitAnyTermination()
      
    } finally {
      spark.stop()
    }
  }
}
```

## 配置说明

```properties
# spark-defaults.conf
spark.sql.streaming.checkpointLocation=/path/to/checkpoint
spark.sql.streaming.minBatchesToRetain=100
spark.sql.streaming.pollingDelay=250ms
```

## 运行方式

1. 提交应用
```bash
spark-submit \
  --class com.example.StructuredStreaming \
  --master yarn \
  --deploy-mode cluster \
  --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.0.0 \
  target/structured-streaming-1.0.jar
```

2. 监控查询
```bash
spark-shell --master yarn
scala> spark.streams.active
```

## 性能优化

1. 批处理优化
```scala
// 设置触发间隔
.trigger(Trigger.ProcessingTime("1 minute"))

// 设置批次大小
.option("maxOffsetsPerTrigger", 10000)
```

2. 状态优化
```scala
// 设置状态超时
.withWatermark("timestamp", "10 minutes")

// 清理过期状态
.groupByKey(...)
.mapGroupsWithState(GroupStateTimeout.EventTimeTimeout())
```

3. 内存优化
```scala
// 设置内存阈值
spark.conf.set("spark.sql.streaming.stateStore.minDeltasForSnapshot", 10)
```

## 监控指标

1. 处理指标
   - 输入速率
   - 处理延迟
   - 批处理时间

2. 状态指标
   - 状态大小
   - 状态更新率
   - 过期状态数

## 注意事项

1. 容错处理
   - 检查点配置
   - 错误恢复
   - 数据重复处理

2. 性能考虑
   - 批次大小
   - 触发间隔
   - 状态管理

3. 监控告警
   - 延迟监控
   - 错误处理
   - 资源使用 