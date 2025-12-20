# 电商数据分析示例

本示例展示如何使用Spark分析电商平台的订单数据、用户行为，并构建推荐系统。

## 功能特点

- 订单数据处理和分析
- 用户行为分析
- 商品关联分析
- 个性化推荐系统

## 代码实现

### 1. 数据模型

```scala
case class Order(
  orderId: String,
  userId: String,
  orderTime: Timestamp,
  totalAmount: Double,
  items: Seq[OrderItem]
)

case class OrderItem(
  productId: String,
  quantity: Int,
  price: Double
)

case class UserBehavior(
  userId: String,
  productId: String,
  behaviorType: String, // view, cart, purchase
  timestamp: Timestamp
)
```

### 2. 订单分析

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.sql.functions._

object OrderAnalysis {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Order Analysis")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取订单数据
    val ordersDF = spark.read
      .json("data/orders.json")
      .as[Order]
    
    // 计算每日销售额
    val dailySales = ordersDF
      .groupBy(date_format($"orderTime", "yyyy-MM-dd").as("date"))
      .agg(sum($"totalAmount").as("total_sales"))
      .orderBy($"date")
    
    // 分析热销商品
    val hotProducts = ordersDF
      .select(explode($"items").as("item"))
      .select($"item.productId", $"item.quantity")
      .groupBy($"productId")
      .agg(sum($"quantity").as("total_quantity"))
      .orderBy($"total_quantity".desc)
  }
}
```

### 3. 用户行为分析

```scala
object UserBehaviorAnalysis {
  def analyzeUserBehavior(behaviorDF: Dataset[UserBehavior]): Unit = {
    // 用户行为转换漏斗
    val funnel = behaviorDF
      .groupBy($"userId")
      .pivot($"behaviorType")
      .count()
      .na.fill(0)
    
    // 计算转化率
    val conversionRates = funnel
      .select(
        (col("purchase") / col("view") * 100).as("view_to_purchase"),
        (col("cart") / col("view") * 100).as("view_to_cart"),
        (col("purchase") / col("cart") * 100).as("cart_to_purchase")
      )
  }
  
  // 用户活跃度分析
  def analyzeUserActivity(behaviorDF: Dataset[UserBehavior]): Unit = {
    val userActivity = behaviorDF
      .groupBy($"userId")
      .agg(
        countDistinct($"productId").as("unique_products"),
        count("*").as("total_actions"),
        datediff(max($"timestamp"), min($"timestamp")).as("active_days")
      )
  }
}
```

### 4. 商品推荐系统

```scala
import org.apache.spark.ml.recommendation.ALS

object ProductRecommendation {
  def trainRecommender(behaviorDF: Dataset[UserBehavior]): Unit = {
    // 准备训练数据
    val ratingDF = behaviorDF
      .filter($"behaviorType" === "purchase")
      .groupBy($"userId", $"productId")
      .count()
      .select(
        col("userId").cast("int"),
        col("productId").cast("int"),
        col("count").cast("float")
      )
    
    // 构建ALS模型
    val als = new ALS()
      .setMaxIter(10)
      .setRegParam(0.01)
      .setUserCol("userId")
      .setItemCol("productId")
      .setRatingCol("count")
    
    // 训练模型
    val model = als.fit(ratingDF)
    
    // 生成推荐
    val userRecs = model.recommendForAllUsers(10)
    val productRecs = model.recommendForAllItems(10)
  }
}
```

### 5. 关联规则挖掘

```scala
object AssociationRules {
  def mineAssociations(ordersDF: Dataset[Order]): Unit = {
    // 准备购物篮数据
    val transactions = ordersDF
      .select($"orderId", explode($"items.productId").as("productId"))
      .groupBy($"orderId")
      .agg(collect_list($"productId").as("basket"))
    
    // 使用FP-Growth算法
    val fpgrowth = new FPGrowth()
      .setItemsCol("basket")
      .setMinSupport(0.01)
      .setMinConfidence(0.5)
    
    // 训练模型并获取关联规则
    val model = fpgrowth.fit(transactions)
    val associations = model.associationRules
  }
}
```

## 配置说明

```properties
# application.conf
data.input.path=/path/to/data
model.output.path=/path/to/models
recommendation.num_recommendations=10
als.rank=10
als.maxIter=10
als.regParam=0.01
```

## 运行方式

1. 准备数据
```bash
# 确保数据格式正确
spark-submit \
  --class com.example.DataPreprocessing \
  target/ecommerce-analysis-1.0.jar
```

2. 运行分析
```bash
spark-submit \
  --class com.example.EcommerceAnalysis \
  --master yarn \
  --executor-memory 4g \
  --driver-memory 2g \
  target/ecommerce-analysis-1.0.jar
```

## 性能优化

1. 数据预处理
```scala
// 对频繁使用的数据进行缓存
ordersDF.cache()
behaviorDF.cache()

// 优化存储格式
ordersDF.write
  .partitionBy("year", "month")
  .parquet("data/processed/orders")
```

2. 并行度调优
```scala
// 设置合适的分区数
spark.sql.shuffle.partitions=200
```

3. 内存管理
```scala
// 设置广播阈值
spark.sql.autoBroadcastJoinThreshold=10485760
```

## 监控指标

1. 业务指标
   - 日均订单量
   - 平均订单金额
   - 用户活跃度
   - 推荐点击率

2. 技术指标
   - 数据处理延迟
   - 模型训练时间
   - 推荐生成速度
   - 资源使用率

## 注意事项

1. 数据质量
   - 处理重复订单
   - 过滤异常数据
   - 统一时间格式

2. 模型调优
   - 定期重训练
   - 特征工程
   - 参数优化

3. 系统扩展
   - 支持增量更新
   - 实时推荐
   - A/B测试支持 