# 日志分析示例

本示例展示如何使用Spark SQL分析Web服务器日志，计算关键指标并生成分析报表。

## 功能特点

- 解析常见的日志格式（Apache、Nginx）
- 计算PV（页面访问量）、UV（独立访客数）
- 分析访问路径和用户行为
- 生成可视化报表

## 代码实现

### 1. 日志解析

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.functions._

object LogAnalysis {
  case class LogRecord(
    timestamp: String,
    ip: String,
    method: String,
    path: String,
    status: Int,
    userAgent: String
  )

  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Log Analysis")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取日志文件
    val logDF = spark.read
      .text("path/to/access.log")
      .as[String]
      .map(line => parseLogLine(line))
      .toDF()
      
    // 注册临时视图
    logDF.createOrReplaceTempView("logs")
  }
  
  def parseLogLine(line: String): LogRecord = {
    // 使用正则表达式解析日志行
    val pattern = """^(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+) (\S+)" (\d{3}) (\d+) "([^"]*)" "([^"]*)"""".r
    
    line match {
      case pattern(ip, _, _, timestamp, method, path, _, status, _, _, userAgent) =>
        LogRecord(timestamp, ip, method, path, status.toInt, userAgent)
      case _ =>
        throw new Exception(s"无法解析日志行: $line")
    }
  }
}
```

### 2. PV统计

```scala
// 计算每小时PV
val hourlyPV = spark.sql("""
  SELECT 
    date_format(timestamp, 'yyyy-MM-dd HH') as hour,
    count(*) as pv
  FROM logs
  GROUP BY date_format(timestamp, 'yyyy-MM-dd HH')
  ORDER BY hour
""")

// 计算每个URL的PV
val urlPV = spark.sql("""
  SELECT 
    path,
    count(*) as pv
  FROM logs
  GROUP BY path
  ORDER BY pv DESC
""")
```

### 3. UV统计

```scala
// 计算每日UV
val dailyUV = spark.sql("""
  SELECT 
    date_format(timestamp, 'yyyy-MM-dd') as date,
    count(distinct ip) as uv
  FROM logs
  GROUP BY date_format(timestamp, 'yyyy-MM-dd')
  ORDER BY date
""")
```

### 4. 访问路径分析

```scala
// 分析用户访问路径
val userPaths = spark.sql("""
  SELECT 
    ip,
    collect_list(path) as path_sequence
  FROM (
    SELECT 
      ip,
      path,
      timestamp
    FROM logs
    ORDER BY ip, timestamp
  )
  GROUP BY ip
""")
```

### 5. 生成报表

```scala
import org.apache.spark.sql.SaveMode

// 保存分析结果
hourlyPV.write
  .mode(SaveMode.Overwrite)
  .csv("reports/hourly_pv")

dailyUV.write
  .mode(SaveMode.Overwrite)
  .csv("reports/daily_uv")

// 导出JSON格式报表
urlPV.write
  .mode(SaveMode.Overwrite)
  .json("reports/url_pv")
```

## 配置说明

```properties
# application.conf
log.input.path=/path/to/logs
log.pattern=combined
report.output.path=/path/to/reports
```

## 运行方式

1. 编译项目
```bash
sbt clean assembly
```

2. 提交到Spark
```bash
spark-submit \
  --class com.example.LogAnalysis \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 2g \
  target/log-analysis-1.0.jar
```

## 性能优化

1. 分区优化
```scala
// 根据时间范围分区
val partitionedDF = logDF.repartition(
  col("year"),
  col("month"),
  col("day")
)
```

2. 缓存策略
```scala
// 缓存频繁使用的数据
logDF.cache()
```

3. 广播变量
```scala
// 广播配置信息
val config = spark.sparkContext.broadcast(loadConfig())
```

## 监控指标

- 处理速度：每秒处理日志行数
- 资源使用：内存、CPU使用率
- 数据量：输入日志大小、输出报表大小
- 错误率：解析失败的日志行比例

## 注意事项

1. 数据清洗
   - 处理异常日志格式
   - 过滤无效记录
   - 统一时间格式

2. 性能考虑
   - 合理设置分区数
   - 避免数据倾斜
   - 优化存储格式

3. 扩展性
   - 支持多种日志格式
   - 可配置的统计指标
   - 灵活的报表格式 