# 实时推荐示例

本示例展示如何使用Spark Streaming和MLlib构建实时推荐系统，包括用户行为跟踪、实时特征更新和个性化推荐。

## 功能特点

- 实时用户行为跟踪
- 动态特征更新
- 实时个性化推荐
- A/B测试支持

## 代码实现

### 1. 用户行为跟踪

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.streaming.Trigger
import org.apache.spark.sql.functions._

object UserBehaviorTracker {
  case class UserEvent(
    userId: String,
    itemId: String,
    eventType: String,
    timestamp: Long,
    properties: Map[String, String]
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Realtime Recommendation")
      .getOrCreate()
    
    import spark.implicits._
    
    // 从Kafka读取用户行为数据
    val userEventsDF = spark
      .readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", "localhost:9092")
      .option("subscribe", "user_events")
      .load()
      .select(from_json($"value".cast("string"), schema).as("event"))
      .select("event.*")
      .as[UserEvent]
  }
  
  // 定义事件模式
  val schema = StructType(Seq(
    StructField("userId", StringType),
    StructField("itemId", StringType),
    StructField("eventType", StringType),
    StructField("timestamp", LongType),
    StructField("properties", MapType(StringType, StringType))
  ))
}
```

### 2. 特征工程

```scala
object FeatureProcessor {
  def processFeatures(eventsDF: DataFrame): Unit = {
    // 计算用户特征
    val userFeatures = eventsDF
      .groupBy($"userId")
      .agg(
        collect_set($"itemId").as("viewed_items"),
        count(when($"eventType" === "purchase", 1)).as("purchase_count"),
        avg(when($"eventType" === "purchase", 1).otherwise(0)).as("purchase_rate")
      )
    
    // 计算物品特征
    val itemFeatures = eventsDF
      .groupBy($"itemId")
      .agg(
        count("*").as("view_count"),
        count(when($"eventType" === "purchase", 1)).as("purchase_count"),
        avg(when($"eventType" === "purchase", 1).otherwise(0)).as("conversion_rate")
      )
    
    // 计算上下文特征
    val contextFeatures = eventsDF
      .groupBy(window($"timestamp", "1 hour"))
      .agg(
        approx_count_distinct($"userId").as("active_users"),
        approx_count_distinct($"itemId").as("active_items")
      )
  }
}
```

### 3. 实时模型更新

```scala
import org.apache.spark.ml.recommendation.ALS
import org.apache.spark.ml.feature.StringIndexer

object ModelUpdater {
  def updateModel(featuresDF: DataFrame): Unit = {
    // 准备训练数据
    val trainingData = featuresDF
      .select($"userId", $"itemId", $"rating")
    
    // 索引用户和物品ID
    val userIndexer = new StringIndexer()
      .setInputCol("userId")
      .setOutputCol("userIndex")
    
    val itemIndexer = new StringIndexer()
      .setInputCol("itemId")
      .setOutputCol("itemIndex")
    
    // 训练ALS模型
    val als = new ALS()
      .setMaxIter(5)
      .setRegParam(0.01)
      .setUserCol("userIndex")
      .setItemCol("itemIndex")
      .setRatingCol("rating")
    
    // 构建管道
    val pipeline = new Pipeline()
      .setStages(Array(userIndexer, itemIndexer, als))
    
    // 增量更新模型
    val model = pipeline.fit(trainingData)
    
    // 保存模型
    model.write.overwrite().save("models/current")
  }
}
```

### 4. 推荐生成器

```scala
object RecommendationGenerator {
  def generateRecommendations(
    userFeaturesDF: DataFrame,
    itemFeaturesDF: DataFrame,
    model: ALSModel
  ): Unit = {
    // 加载当前模型
    val currentModel = ALSModel.load("models/current")
    
    // 生成推荐
    val recommendations = currentModel
      .recommendForUserSubset(userFeaturesDF, 10)
      .select($"userId", explode($"recommendations")
        .as(Seq("itemId", "score")))
    
    // 应用业务规则
    val filteredRecs = recommendations
      .join(itemFeaturesDF, "itemId")
      .filter($"stock" > 0)  // 库存过滤
      .filter($"score" > 0.5)  // 评分过滤
    
    // 实时个性化
    val personalizedRecs = filteredRecs
      .withColumn("final_score",
        $"score" * $"user_preference_weight" * $"context_weight")
      .orderBy($"final_score".desc)
  }
}
```

### 5. A/B测试框架

```scala
object ABTesting {
  def setupTest(
    userEventsDF: DataFrame,
    testConfig: Map[String, Any]
  ): Unit = {
    // 用户分组
    val testGroups = userEventsDF
      .withColumn("group",
        when(hash($"userId") % 100 < testConfig("control_size"), "control")
          .otherwise("treatment"))
    
    // 跟踪指标
    val metrics = testGroups
      .groupBy($"group")
      .agg(
        avg($"click_through_rate").as("ctr"),
        avg($"conversion_rate").as("cvr"),
        avg($"revenue").as("revenue")
      )
    
    // 统计显著性测试
    val testResults = calculateSignificance(metrics)
  }
}
```

## 配置说明

```properties
# application.conf
kafka.bootstrap.servers=localhost:9092
kafka.topic=user_events
model.update.interval=1h
recommendation.count=10
ab.test.control_size=50
feature.decay.factor=0.95
```

## 运行方式

1. 启动系统
```bash
spark-submit \
  --class com.example.RealtimeRecommendation \
  --master yarn \
  --deploy-mode cluster \
  --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.0.0 \
  target/realtime-recommendation-1.0.jar
```

2. 监控服务
```bash
# 查看处理状态
spark-shell --master yarn
scala> spark.streams.active
```

## 性能优化

1. 数据处理优化
```scala
// 设置水印处理延迟数据
.withWatermark("timestamp", "10 minutes")

// 优化shuffle分区
.coalesce(200)
```

2. 模型优化
```scala
// 使用增量更新
.setImplicitPrefs(true)
.setAlpha(0.01)
```

3. 缓存策略
```scala
// 缓存热门物品
val hotItems = spark.sparkContext.broadcast(
  itemFeaturesDF.filter($"view_count" > 1000)
    .collect()
    .toMap
)
```

## 监控指标

1. 系统指标
   - 推荐生成延迟
   - 模型更新时间
   - 资源使用率

2. 业务指标
   - 点击率（CTR）
   - 转化率（CVR）
   - 推荐准确率

## 注意事项

1. 数据处理
   - 处理冷启动问题
   - 特征实时更新
   - 数据质量监控

2. 模型管理
   - 版本控制
   - 回滚机制
   - 模型评估

3. 系统扩展
   - 支持多种算法
   - 自定义特征
   - 灵活的规则引擎 