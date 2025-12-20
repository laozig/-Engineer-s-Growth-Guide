# Spark SQL DataFrame 操作示例

本示例展示如何使用 Spark SQL 的 DataFrame API 进行数据处理和分析。

## 功能特点

- DataFrame 创建和转换
- SQL 查询操作
- 自定义函数
- 数据源集成

## 代码实现

### 1. DataFrame 基础操作

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.functions._

object DataFrameBasics {
  case class Person(
    id: Long,
    name: String,
    age: Int,
    city: String
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("DataFrame Operations")
      .getOrCreate()
    
    import spark.implicits._
    
    try {
      // 创建DataFrame
      val peopleDF = spark.read
        .option("header", "true")
        .csv("data/people.csv")
      
      // 基本查询
      peopleDF.select("name", "age")
        .where($"age" > 20)
        .orderBy($"age".desc)
        .show()
      
      // 聚合操作
      peopleDF.groupBy("city")
        .agg(
          count("*").as("count"),
          avg("age").as("avg_age"),
          min("age").as("min_age"),
          max("age").as("max_age")
        )
        .show()
      
      // 类型转换
      val typedDF = peopleDF
        .select(
          col("id").cast("long"),
          col("name").as("full_name"),
          col("age").cast("int"),
          col("city")
        )
      
    } finally {
      spark.stop()
    }
  }
}
```

### 2. SQL 查询操作

```scala
object SQLQueries {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("SQL Queries")
      .getOrCreate()
    
    try {
      // 读取数据
      val ordersDF = spark.read.parquet("data/orders.parquet")
      val customersDF = spark.read.parquet("data/customers.parquet")
      
      // 创建临时视图
      ordersDF.createOrReplaceTempView("orders")
      customersDF.createOrReplaceTempView("customers")
      
      // SQL查询
      val result = spark.sql("""
        SELECT 
          c.name,
          COUNT(o.order_id) as order_count,
          SUM(o.amount) as total_amount
        FROM customers c
        LEFT JOIN orders o ON c.id = o.customer_id
        GROUP BY c.name
        HAVING COUNT(o.order_id) > 0
        ORDER BY total_amount DESC
      """)
      
      // 窗口函数
      val windowSpec = Window
        .partitionBy("city")
        .orderBy("amount")
        .rowsBetween(Window.unboundedPreceding, Window.currentRow)
      
      val rankedOrders = ordersDF
        .withColumn("city_rank", rank().over(windowSpec))
        .withColumn("running_total", sum("amount").over(windowSpec))
      
    } finally {
      spark.stop()
    }
  }
}
```

### 3. 自定义函数

```scala
object CustomFunctions {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Custom Functions")
      .getOrCreate()
    
    import spark.implicits._
    
    try {
      // 注册UDF
      spark.udf.register("age_category", (age: Int) => {
        if (age < 18) "未成年"
        else if (age < 30) "青年"
        else if (age < 50) "中年"
        else "老年"
      })
      
      // 使用UDF
      val peopleDF = spark.read.parquet("data/people.parquet")
      
      peopleDF
        .select(
          col("name"),
          col("age"),
          callUDF("age_category", col("age")).as("age_category")
        )
        .show()
      
      // 聚合函数UDAF
      class AverageAgeAggregator extends UserDefinedAggregateFunction {
        // 实现聚合函数逻辑
        def inputSchema: StructType = ???
        def bufferSchema: StructType = ???
        def dataType: DataType = ???
        def deterministic: Boolean = true
        def initialize(buffer: MutableAggregationBuffer): Unit = ???
        def update(buffer: MutableAggregationBuffer, input: Row): Unit = ???
        def merge(buffer1: MutableAggregationBuffer, buffer2: Row): Unit = ???
        def evaluate(buffer: Row): Any = ???
      }
      
      // 注册UDAF
      spark.udf.register("avg_age", new AverageAgeAggregator)
      
    } finally {
      spark.stop()
    }
  }
}
```

### 4. 数据源集成

```scala
object DataSourceIntegration {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Data Sources")
      .getOrCreate()
    
    try {
      // 读取CSV
      val csvDF = spark.read
        .option("header", "true")
        .option("inferSchema", "true")
        .csv("data/input.csv")
      
      // 读取JSON
      val jsonDF = spark.read
        .option("multiline", "true")
        .json("data/input.json")
      
      // 读取Parquet
      val parquetDF = spark.read
        .parquet("data/input.parquet")
      
      // 读取数据库
      val jdbcDF = spark.read
        .format("jdbc")
        .option("url", "jdbc:postgresql://localhost:5432/mydatabase")
        .option("dbtable", "users")
        .option("user", "username")
        .option("password", "password")
        .load()
      
      // 保存数据
      csvDF.write
        .mode("overwrite")
        .partitionBy("year", "month")
        .parquet("data/output")
      
      // 流式写入
      val streamingDF = spark.readStream
        .format("kafka")
        .option("kafka.bootstrap.servers", "localhost:9092")
        .option("subscribe", "topic1")
        .load()
      
      val query = streamingDF.writeStream
        .outputMode("append")
        .format("parquet")
        .option("path", "data/streaming/output")
        .option("checkpointLocation", "data/streaming/checkpoint")
        .start()
      
    } finally {
      spark.stop()
    }
  }
}
```

## 配置说明

```properties
# spark-defaults.conf
spark.sql.shuffle.partitions=200
spark.sql.autoBroadcastJoinThreshold=10m
spark.sql.files.maxPartitionBytes=128m
```

## 运行方式

1. 提交应用
```bash
spark-submit \
  --class com.example.DataFrameOperations \
  --master yarn \
  --deploy-mode cluster \
  target/dataframe-operations-1.0.jar
```

2. 交互式分析
```bash
spark-shell --master yarn
```

## 性能优化

1. 查询优化
```scala
// 缓存频繁使用的数据
df.cache()

// 分区裁剪
df.filter($"year" === 2023)
```

2. Join优化
```scala
// 广播Join
val broadcastDF = broadcast(smallDF)
largeDF.join(broadcastDF, "key")
```

3. 数据倾斜处理
```scala
// 加盐处理
df.withColumn("salt", rand() * 10)
  .repartition($"key", $"salt")
```

## 监控指标

1. 执行指标
   - 查询执行时间
   - 内存使用情况
   - 磁盘IO

2. 数据指标
   - 数据量统计
   - 空值比例
   - 数据分布

## 注意事项

1. 性能优化
   - 合理使用缓存
   - 避免数据倾斜
   - 优化Join策略

2. 开发建议
   - 使用DSL语法
   - 控制分区数量
   - 及时释放资源

3. 数据质量
   - 类型转换
   - 空值处理
   - 异常值检测 