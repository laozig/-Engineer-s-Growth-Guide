# Spark Core WordCount 示例

本示例展示如何使用 Spark Core RDD API 实现经典的词频统计功能。

## 功能特点

- 文本文件读取
- RDD 转换操作
- 聚合计算
- 结果排序输出

## 代码实现

### 1. 基础实现

```scala
import org.apache.spark.{SparkConf, SparkContext}

object WordCount {
  def main(args: Array[String]): Unit = {
    // 创建 SparkContext
    val conf = new SparkConf()
      .setAppName("Word Count")
      .setMaster("local[*]")
    val sc = new SparkContext(conf)
    
    try {
      // 读取文本文件
      val textFile = sc.textFile("data/input.txt")
      
      // 分词并计数
      val wordCounts = textFile
        .flatMap(line => line.split("\\s+"))  // 分词
        .map(word => (word.toLowerCase, 1))    // 转换为键值对
        .reduceByKey(_ + _)                    // 按键聚合
        .sortBy(-_._2)                         // 按计数降序排序
      
      // 保存结果
      wordCounts.saveAsTextFile("data/output")
      
    } finally {
      sc.stop()  // 关闭 SparkContext
    }
  }
}
```

### 2. 高级实现

```scala
object AdvancedWordCount {
  def main(args: Array[String]): Unit = {
    val conf = new SparkConf().setAppName("Advanced Word Count")
    val sc = new SparkContext(conf)
    
    try {
      // 读取停用词
      val stopWords = sc.broadcast(
        scala.io.Source.fromFile("data/stop_words.txt")
          .getLines()
          .toSet
      )
      
      // 自定义累加器
      val specialWordCount = sc.longAccumulator("specialWordCount")
      
      // 处理文本
      val wordCounts = sc.textFile("data/input.txt")
        .flatMap { line =>
          // 移除标点符号
          val cleanLine = line.replaceAll("[^a-zA-Z\\s]", "")
          // 分词
          cleanLine.split("\\s+")
        }
        .filter(_.nonEmpty)  // 移除空字符串
        .map(_.toLowerCase)  // 转小写
        .filter { word =>    // 过滤停用词
          val isSpecial = word.length > 10
          if (isSpecial) specialWordCount.add(1)
          !stopWords.value.contains(word)
        }
        .map((_, 1))
        .reduceByKey(_ + _)
        .sortBy(-_._2)
      
      // 计算统计信息
      val totalWords = wordCounts.map(_._2).sum()
      val uniqueWords = wordCounts.count()
      val specialWords = specialWordCount.value
      
      // 保存结果
      wordCounts.coalesce(1)  // 合并为单个文件
        .saveAsTextFile("data/output")
        
      // 保存统计信息
      sc.parallelize(Seq(
        s"Total words: $totalWords",
        s"Unique words: $uniqueWords",
        s"Special words: $specialWords"
      )).saveAsTextFile("data/stats")
      
    } finally {
      sc.stop()
    }
  }
}
```

### 3. 性能优化版本

```scala
object OptimizedWordCount {
  def main(args: Array[String]): Unit = {
    val conf = new SparkConf()
      .setAppName("Optimized Word Count")
      .set("spark.default.parallelism", "10")
      .set("spark.storage.memoryFraction", "0.8")
    
    val sc = new SparkContext(conf)
    
    try {
      // 缓存停用词
      val stopWords = sc.broadcast(loadStopWords())
      
      // 设置合适的分区数
      val numPartitions = sc.defaultParallelism * 2
      
      val wordCounts = sc.textFile("data/input.txt", numPartitions)
        .mapPartitions { lines =>
          // 每个分区进行一次预处理
          val words = lines.flatMap { line =>
            line.toLowerCase
              .replaceAll("[^a-zA-Z\\s]", "")
              .split("\\s+")
              .filter(word => 
                word.nonEmpty && 
                !stopWords.value.contains(word)
              )
          }
          
          // 分区内聚合
          val localCounts = scala.collection.mutable.Map[String, Int]()
          words.foreach { word =>
            localCounts(word) = localCounts.getOrElse(word, 0) + 1
          }
          
          localCounts.iterator
        }
        .reduceByKey(_ + _)
        .sortBy(-_._2)
        .cache()  // 缓存结果用于多次使用
      
      // 输出结果
      wordCounts
        .coalesce(1)
        .saveAsTextFile("data/output")
      
    } finally {
      sc.stop()
    }
  }
  
  def loadStopWords(): Set[String] = {
    // 实现停用词加载逻辑
    Set("the", "a", "an", "and", "or", "but")
  }
}
```

## 配置说明

```properties
# spark-defaults.conf
spark.app.name=Word Count
spark.master=local[*]
spark.executor.memory=2g
spark.driver.memory=1g
spark.default.parallelism=10
```

## 运行方式

1. 本地运行
```bash
spark-submit \
  --class com.example.WordCount \
  --master local[*] \
  target/word-count-1.0.jar
```

2. 集群运行
```bash
spark-submit \
  --class com.example.WordCount \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 2g \
  target/word-count-1.0.jar
```

## 性能优化

1. 分区优化
```scala
// 设置合适的分区数
.repartition(numExecutors * 2)
```

2. 内存优化
```scala
// 缓存中间结果
.cache()

// 手动释放缓存
.unpersist()
```

3. 序列化优化
```scala
conf.set("spark.serializer", "org.apache.spark.serializer.KryoSerializer")
```

## 监控指标

1. 性能指标
   - 处理速度
   - 内存使用
   - 分区均衡度

2. 结果指标
   - 总词数
   - 不同词数
   - 词频分布

## 注意事项

1. 数据处理
   - 文本清洗
   - 停用词过滤
   - 大小写处理

2. 性能考虑
   - 分区数量
   - 内存配置
   - 数据倾斜

3. 扩展性
   - 支持多种输入
   - 自定义分词
   - 结果格式化 