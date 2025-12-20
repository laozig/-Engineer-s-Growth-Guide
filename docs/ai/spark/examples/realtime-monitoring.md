# 实时监控示例

本示例展示如何使用Spark Streaming构建实时监控系统，包括系统指标监控、异常检测和告警系统。

## 功能特点

- 实时数据采集和处理
- 系统指标监控
- 异常检测
- 实时告警

## 代码实现

### 1. 数据采集

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.streaming.Trigger
import org.apache.spark.sql.functions._

object MetricsCollector {
  case class Metric(
    timestamp: Long,
    host: String,
    metric: String,
    value: Double
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Realtime Monitoring")
      .getOrCreate()
    
    import spark.implicits._
    
    // 从Kafka读取指标数据
    val metricsDF = spark
      .readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", "localhost:9092")
      .option("subscribe", "metrics")
      .load()
      .select(from_json($"value".cast("string"), schema).as("metric"))
      .select("metric.*")
      .as[Metric]
  }
  
  // 定义数据模式
  val schema = StructType(Seq(
    StructField("timestamp", LongType),
    StructField("host", StringType),
    StructField("metric", StringType),
    StructField("value", DoubleType)
  ))
}
```

### 2. 指标处理

```scala
object MetricsProcessor {
  def processMetrics(metricsDF: DataFrame): Unit = {
    // 计算滑动窗口统计
    val windowedStats = metricsDF
      .groupBy(
        window($"timestamp", "5 minutes", "1 minute"),
        $"host",
        $"metric"
      )
      .agg(
        avg($"value").as("avg_value"),
        stddev($"value").as("std_value"),
        min($"value").as("min_value"),
        max($"value").as("max_value")
      )
    
    // 计算实时趋势
    val trends = windowedStats
      .withColumn("trend",
        when($"avg_value" > lag("avg_value", 1)
          .over(Window.partitionBy($"host", $"metric")
            .orderBy($"window")), "up")
          .otherwise("down"))
  }
}
```

### 3. 异常检测

```scala
object AnomalyDetector {
  def detectAnomalies(statsDF: DataFrame): Unit = {
    // 使用Z-score方法检测异常
    val anomalies = statsDF
      .withColumn("z_score",
        abs(($"value" - $"avg_value") / $"std_value"))
      .filter($"z_score" > 3)  // 3个标准差以外认为是异常
    
    // 使用变化率检测异常
    val rateAnomalies = statsDF
      .withColumn("rate_change",
        abs(($"value" - lag("value", 1)
          .over(Window.partitionBy($"host", $"metric")
            .orderBy($"timestamp"))) / $"value"))
      .filter($"rate_change" > 0.5)  // 50%以上的变化认为是异常
  }
}
```

### 4. 告警系统

```scala
object AlertSystem {
  def generateAlerts(anomaliesDF: DataFrame): Unit = {
    // 定义告警规则
    val alerts = anomaliesDF
      .withColumn("severity",
        when($"z_score" > 5, "critical")
          .when($"z_score" > 4, "high")
          .when($"z_score" > 3, "medium")
          .otherwise("low"))
    
    // 发送告警
    val query = alerts
      .writeStream
      .foreachBatch { (batchDF: DataFrame, batchId: Long) =>
        // 发送邮件告警
        sendEmailAlerts(batchDF)
        
        // 推送到告警平台
        pushToAlertPlatform(batchDF)
        
        // 保存到数据库
        saveToDatabase(batchDF)
      }
      .start()
  }
  
  def sendEmailAlerts(alertsDF: DataFrame): Unit = {
    // 实现邮件发送逻辑
  }
  
  def pushToAlertPlatform(alertsDF: DataFrame): Unit = {
    // 实现告警平台推送逻辑
  }
  
  def saveToDatabase(alertsDF: DataFrame): Unit = {
    // 实现数据库保存逻辑
  }
}
```

### 5. 监控仪表板

```scala
object Dashboard {
  def updateDashboard(statsDF: DataFrame): Unit = {
    // 更新实时指标
    val dashboardUpdates = statsDF
      .writeStream
      .format("memory")
      .queryName("metrics_dashboard")
      .outputMode("complete")
      .start()
    
    // 暴露REST API
    val api = new DashboardAPI(spark)
    api.start()
  }
}
```

## 配置说明

```properties
# application.conf
kafka.bootstrap.servers=localhost:9092
kafka.topic=metrics
window.duration=5m
window.slide=1m
anomaly.zscore.threshold=3
anomaly.rate.threshold=0.5
alert.email.recipients=admin@example.com
```

## 运行方式

1. 启动Kafka
```bash
# 启动Zookeeper和Kafka
bin/zookeeper-server-start.sh config/zookeeper.properties
bin/kafka-server-start.sh config/server.properties
```

2. 运行监控系统
```bash
spark-submit \
  --class com.example.RealtimeMonitoring \
  --master yarn \
  --deploy-mode cluster \
  --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.0.0 \
  target/realtime-monitoring-1.0.jar
```

## 性能优化

1. 流处理优化
```scala
// 设置触发间隔
.trigger(Trigger.ProcessingTime("10 seconds"))

// 设置检查点
.option("checkpointLocation", "/path/to/checkpoint")
```

2. 状态管理
```scala
// 使用状态存储
.withWatermark("timestamp", "10 minutes")
.groupByKey(...)
.mapGroupsWithState(...)
```

3. 资源配置
```scala
// 设置执行器内存
--executor-memory 4G
--executor-cores 2
```

## 监控指标

1. 系统指标
   - 处理延迟
   - 吞吐量
   - 背压情况
   - 资源使用率

2. 业务指标
   - 告警数量
   - 异常检测准确率
   - 告警响应时间

## 注意事项

1. 数据质量
   - 处理延迟数据
   - 处理重复数据
   - 数据完整性检查

2. 系统可靠性
   - 容错处理
   - 检查点机制
   - 监控和告警

3. 扩展性考虑
   - 支持新指标
   - 自定义告警规则
   - 集成其他数据源 