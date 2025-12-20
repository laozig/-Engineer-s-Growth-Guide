# 图像分类示例

本示例展示如何使用Spark和深度学习框架进行图像分类，包括图像预处理、模型训练和批量预测。

## 功能特点

- 图像数据预处理
- 深度学习模型集成
- 分布式训练
- 批量预测服务

## 代码实现

### 1. 图像预处理

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.ml.image.ImageSchema
import org.apache.spark.sql.functions._

object ImagePreprocessing {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Image Classification")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取图像数据
    val imagesDF = spark.read
      .format("image")
      .load("data/images/")
    
    // 图像转换UDF
    val preprocessUDF = udf((image: Array[Byte]) => {
      // 调整图像大小
      val resized = resize(image, 224, 224)
      
      // 标准化像素值
      val normalized = normalize(resized)
      
      // 转换为张量格式
      val tensor = toTensor(normalized)
      
      tensor
    })
    
    // 应用预处理
    val processedDF = imagesDF
      .withColumn("features", preprocessUDF($"image.data"))
      .withColumn("label", extractLabel($"image.origin"))
  }
  
  def resize(image: Array[Byte], width: Int, height: Int): Array[Byte] = {
    // 实现图像缩放逻辑
  }
  
  def normalize(image: Array[Byte]): Array[Float] = {
    // 实现像素值标准化
  }
  
  def toTensor(pixels: Array[Float]): Array[Float] = {
    // 转换为模型输入格式
  }
}
```

### 2. 模型定义

```scala
import com.intel.analytics.bigdl.nn._
import com.intel.analytics.bigdl.utils.Engine
import com.intel.analytics.bigdl.tensor.Tensor

object ModelDefinition {
  def createModel(): Sequential = {
    val model = Sequential()
    
    // 构建CNN模型
    model.add(SpatialConvolution(3, 64, 3, 3, 1, 1, 1, 1))
      .add(ReLU())
      .add(MaxPooling(2, 2, 2, 2))
      
    model.add(SpatialConvolution(64, 128, 3, 3, 1, 1, 1, 1))
      .add(ReLU())
      .add(MaxPooling(2, 2, 2, 2))
      
    model.add(SpatialConvolution(128, 256, 3, 3, 1, 1, 1, 1))
      .add(ReLU())
      .add(MaxPooling(2, 2, 2, 2))
      
    model.add(View(256 * 28 * 28))
      .add(Linear(256 * 28 * 28, 1024))
      .add(ReLU())
      .add(Dropout(0.5))
      
    model.add(Linear(1024, 512))
      .add(ReLU())
      .add(Dropout(0.5))
      
    model.add(Linear(512, numClasses))
      .add(LogSoftMax())
    
    model
  }
}
```

### 3. 分布式训练

```scala
object DistributedTraining {
  def trainModel(trainDF: DataFrame): Unit = {
    // 初始化分布式环境
    Engine.init(nodeNum, coreNum)
    
    // 创建优化器
    val optimizer = Optimizer(
      model = createModel(),
      sampleRDD = trainDF.rdd,
      criterion = ClassNLLCriterion(),
      batchSize = 256
    )
    
    // 设置优化参数
    optimizer
      .setOptimMethod(new Adam())
      .setMaxEpoch(50)
      .setValidation(
        trigger = Trigger.everyEpoch,
        sampleRDD = validationDF.rdd,
        validator = new Top1Accuracy,
        batchSize = 256
      )
    
    // 训练模型
    val trainedModel = optimizer.optimize()
    
    // 保存模型
    trainedModel.save("models/image_classifier")
  }
}
```

### 4. 批量预测

```scala
object BatchPrediction {
  def predict(model: Module[Float], imagesDF: DataFrame): DataFrame = {
    // 创建预测RDD
    val predictRDD = imagesDF.rdd.mapPartitions { partition =>
      val localModel = model.cloneModule()
      
      partition.map { row =>
        val features = row.getAs[Array[Float]]("features")
        val tensor = Tensor(features, Array(1, 3, 224, 224))
        val output = localModel.forward(tensor)
        val prediction = output.toTensor[Float].max(1)._2.valueAt(1)
        
        (row.getAs[String]("image.origin"), prediction)
      }
    }
    
    // 转换为DataFrame
    val predictions = spark.createDataFrame(predictRDD)
      .toDF("image_path", "prediction")
    
    // 添加预测标签
    val labelMap = loadLabelMap()
    val labelUDF = udf((prediction: Int) => labelMap(prediction))
    
    predictions.withColumn("predicted_label", labelUDF($"prediction"))
  }
}
```

### 5. 性能评估

```scala
object ModelEvaluation {
  def evaluateModel(predictions: DataFrame): Unit = {
    // 计算准确率
    val accuracy = predictions
      .filter($"label" === $"prediction")
      .count().toDouble / predictions.count()
    
    // 计算混淆矩阵
    val confusionMatrix = predictions
      .groupBy($"label", $"prediction")
      .count()
      .orderBy($"label", $"prediction")
    
    // 计算每个类别的指标
    val metrics = predictions
      .groupBy($"label")
      .agg(
        avg(when($"label" === $"prediction", 1).otherwise(0)).as("precision"),
        count(when($"label" === $"prediction", 1)).as("true_positives"),
        count(when($"label" =!= $"prediction", 1)).as("false_negatives")
      )
  }
}
```

## 配置说明

```properties
# application.conf
image.input.path=/path/to/images
model.output.path=/path/to/models
training.batch_size=256
training.num_epochs=50
training.learning_rate=0.001
prediction.batch_size=64
```

## 运行方式

1. 准备环境
```bash
# 安装依赖
pip install tensorflow
pip install opencv-python
```

2. 训练模型
```bash
spark-submit \
  --class com.example.ImageClassification \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 8g \
  --executor-cores 4 \
  target/image-classification-1.0.jar train
```

3. 运行预测
```bash
spark-submit \
  --class com.example.ImageClassification \
  --master yarn \
  --deploy-mode cluster \
  target/image-classification-1.0.jar predict
```

## 性能优化

1. 数据加载优化
```scala
// 使用缓存
imagesDF.cache()

// 优化分区
imagesDF.repartition(numExecutors)
```

2. 训练优化
```scala
// 梯度累积
optimizer.setGradientClippingBy(10.0)

// 学习率调度
optimizer.setLearningRateSchedule(
  new ExponentialDecay(0.1, 0.95)
)
```

3. 预测优化
```scala
// 批量预测
.coalesce(numExecutors)
.persist(StorageLevel.MEMORY_AND_DISK)
```

## 监控指标

1. 训练指标
   - 训练损失
   - 验证准确率
   - 学习率变化
   - GPU利用率

2. 预测指标
   - 预测延迟
   - 吞吐量
   - 内存使用
   - 准确率

## 注意事项

1. 数据处理
   - 图像格式统一
   - 数据增强
   - 类别平衡

2. 模型选择
   - 模型复杂度
   - 计算资源
   - 预测延迟

3. 部署考虑
   - 模型压缩
   - 批处理策略
   - 资源配置 