# 文本处理示例

本示例展示如何使用Spark进行文本分类、关键词提取和情感分析。

## 功能特点

- 文本预处理和清洗
- 文本分类（新闻分类、垃圾邮件检测等）
- 关键词提取和主题建模
- 情感分析

## 代码实现

### 1. 文本预处理

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.ml.feature._

object TextPreprocessing {
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Text Processing")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取文本数据
    val textDF = spark.read
      .text("data/texts.txt")
      .select($"value".as("text"))
    
    // 分词
    val tokenizer = new Tokenizer()
      .setInputCol("text")
      .setOutputCol("words")
    
    // 去除停用词
    val remover = new StopWordsRemover()
      .setInputCol("words")
      .setOutputCol("filtered")
    
    // 词干提取
    val stemmer = new RegexTokenizer()
      .setInputCol("filtered")
      .setOutputCol("stems")
      .setPattern("\\w+")
    
    // 构建处理管道
    val pipeline = new Pipeline()
      .setStages(Array(tokenizer, remover, stemmer))
    
    val processedDF = pipeline.fit(textDF).transform(textDF)
  }
}
```

### 2. 文本分类

```scala
object TextClassification {
  def trainClassifier(textDF: DataFrame): Unit = {
    // TF-IDF特征提取
    val hashingTF = new HashingTF()
      .setInputCol("filtered")
      .setOutputCol("rawFeatures")
      .setNumFeatures(20000)
    
    val idf = new IDF()
      .setInputCol("rawFeatures")
      .setOutputCol("features")
    
    // 训练分类器
    val classifier = new LogisticRegression()
      .setMaxIter(20)
      .setRegParam(0.01)
    
    // 构建分类管道
    val pipeline = new Pipeline()
      .setStages(Array(hashingTF, idf, classifier))
    
    // 划分训练集和测试集
    val Array(trainDF, testDF) = textDF.randomSplit(Array(0.8, 0.2))
    
    // 训练模型
    val model = pipeline.fit(trainDF)
    
    // 评估模型
    val predictions = model.transform(testDF)
    val evaluator = new MulticlassClassificationEvaluator()
    val accuracy = evaluator.evaluate(predictions)
  }
}
```

### 3. 关键词提取

```scala
object KeywordExtraction {
  def extractKeywords(textDF: DataFrame): Unit = {
    // Word2Vec词向量
    val word2Vec = new Word2Vec()
      .setInputCol("filtered")
      .setOutputCol("vectors")
      .setVectorSize(100)
      .setMinCount(5)
    
    val model = word2Vec.fit(textDF)
    
    // 查找相似词
    model.findSynonyms("target_word", 10)
    
    // LDA主题模型
    val lda = new LDA()
      .setK(10)
      .setMaxIter(10)
      .setFeaturesCol("features")
    
    val ldaModel = lda.fit(textDF)
    
    // 提取主题词
    val topics = ldaModel.describeTopics(10)
  }
}
```

### 4. 情感分析

```scala
object SentimentAnalysis {
  def analyzeSentiment(textDF: DataFrame): Unit = {
    // 加载情感词典
    val sentimentWords = spark.read
      .csv("data/sentiment_dict.csv")
      .as[(String, Double)]
      .collect()
      .toMap
    
    // 广播词典
    val broadcastDict = spark.sparkContext.broadcast(sentimentWords)
    
    // 定义UDF计算情感得分
    val sentimentScore = udf((words: Seq[String]) => {
      words.map(word => broadcastDict.value.getOrElse(word, 0.0)).sum
    })
    
    // 计算情感得分
    val scoredDF = textDF
      .withColumn("sentiment_score", sentimentScore($"filtered"))
      .withColumn("sentiment", 
        when($"sentiment_score" > 0, "positive")
          .when($"sentiment_score" < 0, "negative")
          .otherwise("neutral"))
  }
}
```

## 配置说明

```properties
# application.conf
text.input.path=/path/to/texts
model.output.path=/path/to/models
word2vec.vector_size=100
lda.num_topics=10
sentiment.dict.path=/path/to/sentiment_dict.csv
```

## 运行方式

1. 准备环境
```bash
# 安装依赖
pip install nltk
python -c "import nltk; nltk.download('punkt')"
```

2. 运行处理
```bash
spark-submit \
  --class com.example.TextProcessing \
  --master yarn \
  --executor-memory 4g \
  target/text-processing-1.0.jar
```

## 性能优化

1. 文本处理优化
```scala
// 使用广播变量
val stopWords = spark.sparkContext.broadcast(
  StopWordsRemover.loadDefaultStopWords("english")
)

// 缓存处理后的数据
processedDF.cache()
```

2. 特征提取优化
```scala
// 降维
val pca = new PCA()
  .setInputCol("features")
  .setOutputCol("pcaFeatures")
  .setK(50)
```

3. 模型训练优化
```scala
// 并行化训练
spark.conf.set("spark.sql.shuffle.partitions", 200)
```

## 监控指标

1. 性能指标
   - 处理速度
   - 内存使用
   - 模型训练时间

2. 质量指标
   - 分类准确率
   - 关键词提取质量
   - 情感分析准确度

## 注意事项

1. 数据预处理
   - 处理多语言文本
   - 清理HTML标签
   - 处理特殊字符

2. 模型选择
   - 根据数据规模选择
   - 考虑实时性要求
   - 平衡精度和效率

3. 系统扩展
   - 支持新语言
   - 自定义词典
   - 模型更新机制 