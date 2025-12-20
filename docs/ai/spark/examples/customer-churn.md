# 客户流失预测示例

本示例展示如何使用Spark MLlib构建客户流失预测模型，包括特征工程、模型训练和预测服务。

## 功能特点

- 数据预处理和特征工程
- 模型训练和评估
- 预测服务部署
- 模型监控和更新

## 代码实现

### 1. 数据准备

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.ml.feature._
import org.apache.spark.ml.classification.RandomForestClassifier
import org.apache.spark.ml.evaluation.BinaryClassificationEvaluator

object DataPreparation {
  case class Customer(
    customerId: String,
    age: Int,
    gender: String,
    location: String,
    accountAge: Int,
    totalSpent: Double,
    lastPurchase: Long,
    purchaseFrequency: Double,
    productCategories: Seq[String],
    supportTickets: Int,
    isChurned: Boolean
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Customer Churn Prediction")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取客户数据
    val customersDF = spark.read
      .parquet("data/customers.parquet")
      .as[Customer]
    
    // 特征预处理
    val preprocessor = new Pipeline().setStages(Array(
      // 类别特征编码
      new StringIndexer()
        .setInputCol("gender")
        .setOutputCol("genderIndex"),
      new StringIndexer()
        .setInputCol("location")
        .setOutputCol("locationIndex"),
      
      // 类别特征独热编码
      new OneHotEncoder()
        .setInputCols(Array("genderIndex", "locationIndex"))
        .setOutputCols(Array("genderVec", "locationVec")),
      
      // 数值特征标准化
      new StandardScaler()
        .setInputCol("numericFeatures")
        .setOutputCol("scaledFeatures")
    ))
  }
}
```

### 2. 特征工程

```scala
object FeatureEngineering {
  def createFeatures(customersDF: DataFrame): DataFrame = {
    // 创建数值特征
    val numericFeatures = customersDF
      .select(
        $"customerId",
        array(
          $"age",
          $"accountAge",
          $"totalSpent",
          datediff(current_timestamp(), from_unixtime($"lastPurchase")).as("daysSinceLastPurchase"),
          $"purchaseFrequency",
          $"supportTickets"
        ).as("numericFeatures")
      )
    
    // 创建类别特征
    val categoryFeatures = customersDF
      .select(
        $"customerId",
        $"gender",
        $"location",
        size($"productCategories").as("uniqueCategories")
      )
    
    // 创建行为特征
    val behaviorFeatures = customersDF
      .select(
        $"customerId",
        when($"totalSpent" / $"accountAge" > 100, 1).otherwise(0).as("highValueCustomer"),
        when($"supportTickets" > 5, 1).otherwise(0).as("highSupportNeeds")
      )
    
    // 合并特征
    val features = numericFeatures
      .join(categoryFeatures, "customerId")
      .join(behaviorFeatures, "customerId")
  }
}
```

### 3. 模型训练

```scala
object ModelTraining {
  def trainModel(featuresDF: DataFrame): Unit = {
    // 数据集划分
    val Array(trainingData, testData) = featuresDF
      .randomSplit(Array(0.8, 0.2), seed = 12345)
    
    // 创建随机森林分类器
    val rf = new RandomForestClassifier()
      .setLabelCol("isChurned")
      .setFeaturesCol("features")
      .setNumTrees(100)
      .setMaxDepth(10)
      .setFeatureSubsetStrategy("sqrt")
    
    // 构建完整管道
    val pipeline = new Pipeline()
      .setStages(Array(preprocessor, rf))
    
    // 训练模型
    val model = pipeline.fit(trainingData)
    
    // 评估模型
    val predictions = model.transform(testData)
    val evaluator = new BinaryClassificationEvaluator()
      .setLabelCol("isChurned")
      .setRawPredictionCol("rawPrediction")
    
    val auc = evaluator.evaluate(predictions)
    println(s"AUC = $auc")
    
    // 特征重要性
    val featureImportances = model.stages.last
      .asInstanceOf[RandomForestClassificationModel]
      .featureImportances
  }
}
```

### 4. 预测服务

```scala
object PredictionService {
  def servePredictions(model: PipelineModel): Unit = {
    // 创建预测服务
    val predictionService = new StreamingPredictionService(model)
    
    // 从Kafka读取实时数据
    val customerStream = spark
      .readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", "localhost:9092")
      .option("subscribe", "customer_events")
      .load()
    
    // 实时预测
    val predictions = predictionService
      .transform(customerStream)
      .select(
        $"customerId",
        $"prediction".as("churnProbability"),
        when($"prediction" > 0.5, "High Risk")
          .otherwise("Low Risk").as("riskLevel")
      )
    
    // 输出预测结果
    val query = predictions
      .writeStream
      .outputMode("append")
      .format("kafka")
      .option("kafka.bootstrap.servers", "localhost:9092")
      .option("topic", "churn_predictions")
      .start()
  }
}
```

### 5. 模型监控

```scala
object ModelMonitoring {
  def monitorModel(predictionsDF: DataFrame): Unit = {
    // 计算性能指标
    val metrics = predictionsDF
      .groupBy(window($"timestamp", "1 day"))
      .agg(
        avg($"prediction").as("avg_churn_probability"),
        count(when($"prediction" > 0.5, 1)).as("high_risk_customers"),
        avg(when($"actual" === $"prediction", 1).otherwise(0)).as("accuracy")
      )
    
    // 特征漂移检测
    val featureDrift = calculateFeatureDrift(predictionsDF)
    
    // 模型性能报告
    val report = generateModelReport(metrics, featureDrift)
  }
  
  def calculateFeatureDrift(df: DataFrame): DataFrame = {
    // 计算特征分布的变化
    val currentDist = calculateDistribution(df)
    val baselineDist = loadBaselineDistribution()
    
    val drift = currentDist
      .join(baselineDist, "feature")
      .select(
        $"feature",
        abs($"current_dist" - $"baseline_dist").as("drift_score")
      )
    
    drift
  }
}
```

## 配置说明

```properties
# application.conf
data.input.path=/path/to/customers
model.output.path=/path/to/models
feature.importance.threshold=0.05
prediction.probability.threshold=0.5
monitoring.window.duration=1d
```

## 运行方式

1. 训练模型
```bash
spark-submit \
  --class com.example.ChurnPrediction \
  --master yarn \
  --deploy-mode cluster \
  target/churn-prediction-1.0.jar train
```

2. 启动预测服务
```bash
spark-submit \
  --class com.example.ChurnPrediction \
  --master yarn \
  --deploy-mode cluster \
  target/churn-prediction-1.0.jar serve
```

## 性能优化

1. 特征优化
```scala
// 特征选择
val selector = new ChiSqSelector()
  .setNumTopFeatures(20)
  .setFeaturesCol("features")
  .setLabelCol("isChurned")
  .setOutputCol("selectedFeatures")
```

2. 模型优化
```scala
// 交叉验证
val paramGrid = new ParamGridBuilder()
  .addGrid(rf.numTrees, Array(50, 100, 200))
  .addGrid(rf.maxDepth, Array(5, 10, 15))
  .build()

val cv = new CrossValidator()
  .setEstimator(pipeline)
  .setEvaluator(evaluator)
  .setEstimatorParamMaps(paramGrid)
  .setNumFolds(3)
```

3. 预测优化
```scala
// 批量预测
.trigger(Trigger.ProcessingTime("5 minutes"))
.coalesce(10)
```

## 监控指标

1. 模型指标
   - AUC-ROC曲线
   - 精确率和召回率
   - F1分数
   - 混淆矩阵

2. 业务指标
   - 预测准确率
   - 客户挽留率
   - ROI分析

## 注意事项

1. 数据质量
   - 处理缺失值
   - 异常值检测
   - 特征标准化

2. 模型管理
   - 版本控制
   - A/B测试
   - 模型更新策略

3. 业务集成
   - 客户服务集成
   - 营销活动联动
   - 干预措施制定 